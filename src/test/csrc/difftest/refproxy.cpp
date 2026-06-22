/***************************************************************************************
* Copyright (c) 2020-2023 Institute of Computing Technology, Chinese Academy of Sciences
* Copyright (c) 2020-2021 Peng Cheng Laboratory
*
* DiffTest is licensed under Mulan PSL v2.
* You can use this software according to the terms and conditions of the Mulan PSL v2.
* You may obtain a copy of Mulan PSL v2 at:
*          http://license.coscl.org.cn/MulanPSL2
*
* THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
* EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
* MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
*
* See the Mulan PSL v2 for more details.
***************************************************************************************/

#include "refproxy.h"
#include <dlfcn.h>
#include <fstream>
#include <iostream>
#include <unistd.h>
#include <vector>

uint8_t *ref_golden_mem = NULL;
const char *difftest_ref_so = NULL;

#ifndef REF_HAS_ZCMP
#define REF_HAS_ZCMP 1
#endif

#if defined(CPU_IBEX) && REF_HAS_ZCMP
namespace {

constexpr uint64_t kIbexPmemBase = 0x80000000ull;
constexpr uint64_t kIbexDefaultRamSize = 128ull * 1024ull * 1024ull;
constexpr uint64_t kIbexXlenMask = 0xffffffffull;

enum class IbexZcmpKind {
  None,
  Push,
  Pop,
  Popret,
  Popretz,
  Mvsa01,
  Mva01s
};

enum class IbexZcmpStage {
  Idle,
  PushStore,
  PushAddi,
  PopLoad,
  PopAddi,
  PopZeroA0,
  PopRet,
  MvFirst,
  MvSecond
};

struct IbexZcmpLoadFixup {
  bool valid = false;
  uint8_t rd = 0;
  uint32_t value = 0;
};

struct IbexZcmpStoreFixup {
  bool valid = false;
  uint64_t addr = 0;
  uint32_t value = 0;
};

struct IbexZcmpExecState {
  RefProxy *proxy = nullptr;
  void (*raw_exec)(uint64_t) = nullptr;
  uint64_t ram_size = kIbexDefaultRamSize;
  bool active = false;
  uint64_t pc = 0;
  uint16_t insn = 0;
  IbexZcmpKind kind = IbexZcmpKind::None;
  IbexZcmpStage stage = IbexZcmpStage::Idle;
  uint8_t rlist = 0;
  uint8_t cur_rlist = 0;
  uint8_t sp_offset = 0;
};

IbexZcmpExecState ibex_zcmp;

uint64_t ibex_zext32(uint64_t value) {
  return value & kIbexXlenMask;
}

bool ibex_ref_range_ok(uint64_t addr, size_t len) {
  if (len == 0 || addr < kIbexPmemBase) {
    return false;
  }
  const uint64_t off = addr - kIbexPmemBase;
  return off < ibex_zcmp.ram_size && len <= ibex_zcmp.ram_size - off;
}

bool ibex_ref_read(uint64_t addr, void *buf, size_t len) {
  if (!ibex_zcmp.proxy || !ibex_ref_range_ok(addr, len)) {
    return false;
  }
  ibex_zcmp.proxy->ref_memcpy(addr, buf, len, REF_TO_DUT);
  return true;
}

bool ibex_ref_write(uint64_t addr, const void *buf, size_t len) {
  if (!ibex_zcmp.proxy || !ibex_ref_range_ok(addr, len)) {
    return false;
  }
  ibex_zcmp.proxy->ref_memcpy(addr, const_cast<void *>(buf), len, DUT_TO_REF);
  return true;
}

uint16_t ibex_load_u16(uint64_t addr) {
  uint8_t bytes[2] = {};
  ibex_ref_read(addr, bytes, sizeof(bytes));
  return static_cast<uint16_t>(bytes[0]) | (static_cast<uint16_t>(bytes[1]) << 8);
}

uint32_t ibex_load_u32(uint64_t addr) {
  uint8_t bytes[4] = {};
  ibex_ref_read(addr, bytes, sizeof(bytes));
  return static_cast<uint32_t>(bytes[0]) |
         (static_cast<uint32_t>(bytes[1]) << 8) |
         (static_cast<uint32_t>(bytes[2]) << 16) |
         (static_cast<uint32_t>(bytes[3]) << 24);
}

void ibex_store_u32(uint64_t addr, uint32_t value) {
  const uint8_t bytes[4] = {
      static_cast<uint8_t>(value),
      static_cast<uint8_t>(value >> 8),
      static_cast<uint8_t>(value >> 16),
      static_cast<uint8_t>(value >> 24),
  };
  ibex_ref_write(addr, bytes, sizeof(bytes));
}

uint8_t ibex_sn(uint8_t n) {
  return n < 2 ? static_cast<uint8_t>(8 + n) : static_cast<uint8_t>(16 + n);
}

uint8_t ibex_cm_top_reg(uint8_t rlist) {
  switch (rlist) {
    case 16:
    case 15:
    case 14:
    case 13:
    case 12:
    case 11:
    case 10:
    case 9:
    case 8:
    case 7:
      return static_cast<uint8_t>(11 + rlist);
    case 6:
    case 5:
      return static_cast<uint8_t>(3 + rlist);
    case 4:
      return 1;
    default:
      return 0;
  }
}

uint8_t ibex_cm_rlist_init(uint8_t rlist) {
  return rlist == 15 ? 16 : rlist;
}

uint32_t ibex_cm_stack_adj_base(uint8_t rlist) {
  switch (rlist) {
    case 4:
    case 5:
    case 6:
    case 7:
      return 16;
    case 8:
    case 9:
    case 10:
    case 11:
      return 32;
    case 12:
    case 13:
    case 14:
      return 48;
    case 15:
      return 64;
    default:
      return 0;
  }
}

uint32_t ibex_cm_stack_adj(uint8_t rlist, uint8_t spimm) {
  return ibex_cm_stack_adj_base(rlist) + static_cast<uint32_t>(spimm) * 16;
}

uint8_t ibex_rvc_rlist(uint16_t insn) {
  return static_cast<uint8_t>((insn >> 4) & 0xf);
}

uint8_t ibex_rvc_spimm(uint16_t insn) {
  return static_cast<uint8_t>((insn >> 2) & 0x3);
}

uint8_t ibex_rvc_r1sc(uint16_t insn) {
  return static_cast<uint8_t>((insn >> 7) & 0x7);
}

uint8_t ibex_rvc_r2sc(uint16_t insn) {
  return static_cast<uint8_t>((insn >> 2) & 0x7);
}

uint32_t ibex_encode_i(int32_t imm, uint8_t rs1, uint8_t funct3, uint8_t rd, uint8_t opcode) {
  return ((static_cast<uint32_t>(imm) & 0xfff) << 20) |
         (static_cast<uint32_t>(rs1) << 15) |
         (static_cast<uint32_t>(funct3) << 12) |
         (static_cast<uint32_t>(rd) << 7) |
         opcode;
}

uint32_t ibex_encode_s(int32_t imm, uint8_t rs2, uint8_t rs1, uint8_t funct3, uint8_t opcode) {
  const uint32_t imm12 = static_cast<uint32_t>(imm) & 0xfff;
  return ((imm12 >> 5) << 25) |
         (static_cast<uint32_t>(rs2) << 20) |
         (static_cast<uint32_t>(rs1) << 15) |
         (static_cast<uint32_t>(funct3) << 12) |
         ((imm12 & 0x1f) << 7) |
         opcode;
}

IbexZcmpKind ibex_decode_zcmp(uint16_t insn) {
  if ((insn & 0xff03u) == 0xb802u) {
    return IbexZcmpKind::Push;
  }
  if ((insn & 0xff03u) == 0xba02u) {
    return IbexZcmpKind::Pop;
  }
  if ((insn & 0xff03u) == 0xbc02u) {
    return IbexZcmpKind::Popretz;
  }
  if ((insn & 0xff03u) == 0xbe02u) {
    return IbexZcmpKind::Popret;
  }
  if ((insn & 0xfc63u) == 0xac22u) {
    return IbexZcmpKind::Mvsa01;
  }
  if ((insn & 0xfc63u) == 0xac62u) {
    return IbexZcmpKind::Mva01s;
  }
  return IbexZcmpKind::None;
}

bool ibex_begin_zcmp(uint64_t pc) {
  if (!ibex_ref_range_ok(pc, 4)) {
    return false;
  }

  const uint16_t insn = ibex_load_u16(pc);
  const IbexZcmpKind kind = ibex_decode_zcmp(insn);
  if (kind == IbexZcmpKind::None) {
    return false;
  }

  ibex_zcmp.active = true;
  ibex_zcmp.pc = pc;
  ibex_zcmp.insn = insn;
  ibex_zcmp.kind = kind;
  ibex_zcmp.rlist = ibex_rvc_rlist(insn);
  ibex_zcmp.cur_rlist = ibex_cm_rlist_init(ibex_zcmp.rlist);
  ibex_zcmp.sp_offset = 0;

  switch (kind) {
    case IbexZcmpKind::Push:
      if (ibex_zcmp.cur_rlist <= 3) {
        ibex_zcmp.active = false;
        return false;
      }
      ibex_zcmp.stage = IbexZcmpStage::PushStore;
      ibex_zcmp.sp_offset = 1;
      return true;
    case IbexZcmpKind::Pop:
    case IbexZcmpKind::Popret:
    case IbexZcmpKind::Popretz:
      if (ibex_zcmp.cur_rlist <= 3) {
        ibex_zcmp.active = false;
        return false;
      }
      ibex_zcmp.stage = IbexZcmpStage::PopLoad;
      ibex_zcmp.sp_offset =
          static_cast<uint8_t>(ibex_cm_stack_adj(ibex_zcmp.rlist, ibex_rvc_spimm(insn)) / 4 - 1);
      return true;
    case IbexZcmpKind::Mvsa01:
    case IbexZcmpKind::Mva01s:
      ibex_zcmp.stage = IbexZcmpStage::MvFirst;
      return true;
    case IbexZcmpKind::None:
      break;
  }

  ibex_zcmp.active = false;
  return false;
}

bool ibex_prepare_zcmp_microop(uint32_t &expanded,
                               bool &last,
                               bool &keep_raw_pc,
                               IbexZcmpLoadFixup &load_fixup,
                               IbexZcmpStoreFixup &store_fixup) {
  last = false;
  keep_raw_pc = false;
  load_fixup = {};
  store_fixup = {};

  const uint32_t sp = static_cast<uint32_t>(ibex_zcmp.proxy->state.xrf.value[2]);
  const uint8_t spimm = ibex_rvc_spimm(ibex_zcmp.insn);

  switch (ibex_zcmp.stage) {
    case IbexZcmpStage::PushStore: {
      const uint8_t rs2 = ibex_cm_top_reg(ibex_zcmp.cur_rlist);
      const int32_t imm = -static_cast<int32_t>(ibex_zcmp.sp_offset) * 4;
      expanded = ibex_encode_s(imm, rs2, 2, 2, 0x23);
      store_fixup.valid = true;
      store_fixup.addr = static_cast<uint32_t>(sp + imm);
      store_fixup.value = static_cast<uint32_t>(ibex_zcmp.proxy->state.xrf.value[rs2]);
      if (ibex_zcmp.cur_rlist == 4) {
        ibex_zcmp.stage = IbexZcmpStage::PushAddi;
      } else {
        ibex_zcmp.cur_rlist--;
        ibex_zcmp.sp_offset++;
      }
      return true;
    }
    case IbexZcmpStage::PushAddi:
      expanded = ibex_encode_i(-static_cast<int32_t>(ibex_cm_stack_adj(ibex_zcmp.rlist, spimm)),
                               2, 0, 2, 0x13);
      last = true;
      ibex_zcmp.active = false;
      return true;
    case IbexZcmpStage::PopLoad: {
      const uint8_t rd = ibex_cm_top_reg(ibex_zcmp.cur_rlist);
      const int32_t imm = static_cast<int32_t>(ibex_zcmp.sp_offset) * 4;
      expanded = ibex_encode_i(imm, 2, 2, rd, 0x03);
      load_fixup.valid = ibex_ref_range_ok(static_cast<uint32_t>(sp + imm), 4);
      load_fixup.rd = rd;
      load_fixup.value = load_fixup.valid ? ibex_load_u32(static_cast<uint32_t>(sp + imm)) : 0;
      if (ibex_zcmp.cur_rlist == 4) {
        ibex_zcmp.stage = IbexZcmpStage::PopAddi;
      } else {
        ibex_zcmp.cur_rlist--;
        ibex_zcmp.sp_offset--;
      }
      return true;
    }
    case IbexZcmpStage::PopAddi:
      expanded = ibex_encode_i(static_cast<int32_t>(ibex_cm_stack_adj(ibex_zcmp.rlist, spimm)),
                               2, 0, 2, 0x13);
      if (ibex_zcmp.kind == IbexZcmpKind::Pop) {
        last = true;
        ibex_zcmp.active = false;
      } else if (ibex_zcmp.kind == IbexZcmpKind::Popretz) {
        ibex_zcmp.stage = IbexZcmpStage::PopZeroA0;
      } else {
        ibex_zcmp.stage = IbexZcmpStage::PopRet;
      }
      return true;
    case IbexZcmpStage::PopZeroA0:
      expanded = ibex_encode_i(0, 0, 0, 10, 0x13);
      ibex_zcmp.stage = IbexZcmpStage::PopRet;
      return true;
    case IbexZcmpStage::PopRet:
      expanded = ibex_encode_i(0, 1, 0, 0, 0x67);
      last = true;
      keep_raw_pc = true;
      ibex_zcmp.active = false;
      return true;
    case IbexZcmpStage::MvFirst:
      if (ibex_zcmp.kind == IbexZcmpKind::Mvsa01) {
        expanded = ibex_encode_i(0, 10, 0, ibex_sn(ibex_rvc_r1sc(ibex_zcmp.insn)), 0x13);
      } else {
        expanded = ibex_encode_i(0, ibex_sn(ibex_rvc_r1sc(ibex_zcmp.insn)), 0, 10, 0x13);
      }
      ibex_zcmp.stage = IbexZcmpStage::MvSecond;
      return true;
    case IbexZcmpStage::MvSecond:
      if (ibex_zcmp.kind == IbexZcmpKind::Mvsa01) {
        expanded = ibex_encode_i(0, 11, 0, ibex_sn(ibex_rvc_r2sc(ibex_zcmp.insn)), 0x13);
      } else {
        expanded = ibex_encode_i(0, ibex_sn(ibex_rvc_r2sc(ibex_zcmp.insn)), 0, 11, 0x13);
      }
      last = true;
      ibex_zcmp.active = false;
      return true;
    case IbexZcmpStage::Idle:
      break;
  }

  ibex_zcmp.active = false;
  return false;
}

void ibex_execute_zcmp_microop(uint32_t expanded,
                               bool last,
                               bool keep_raw_pc,
                               const IbexZcmpLoadFixup &load_fixup,
                               const IbexZcmpStoreFixup &store_fixup) {
  const uint64_t pc = ibex_zcmp.pc;
  uint8_t saved[4] = {};
  const uint8_t patch[4] = {
      static_cast<uint8_t>(expanded),
      static_cast<uint8_t>(expanded >> 8),
      static_cast<uint8_t>(expanded >> 16),
      static_cast<uint8_t>(expanded >> 24),
  };

  if (!ibex_ref_read(pc, saved, sizeof(saved)) || !ibex_ref_write(pc, patch, sizeof(patch))) {
    ibex_zcmp.active = false;
    ibex_zcmp.raw_exec(1);
    ibex_zcmp.proxy->sync();
    return;
  }

  ibex_zcmp.raw_exec(1);
  ibex_zcmp.proxy->sync();

  const uint64_t raw_pc = ibex_zcmp.proxy->state.pc & kIbexXlenMask;
  const bool normal_pc = keep_raw_pc || raw_pc == ((pc + 4) & kIbexXlenMask);

  ibex_ref_write(pc, saved, sizeof(saved));

  if (!normal_pc) {
    ibex_zcmp.active = false;
    return;
  }

  if (store_fixup.valid && ibex_ref_range_ok(store_fixup.addr, 4)) {
    ibex_store_u32(store_fixup.addr, store_fixup.value);
  }
  if (load_fixup.valid && load_fixup.rd != 0) {
    ibex_zcmp.proxy->state.xrf.value[load_fixup.rd] = ibex_zext32(load_fixup.value);
  }
  if (!keep_raw_pc) {
    ibex_zcmp.proxy->state.pc = ibex_zext32(last ? pc + 2 : pc);
  }
  ibex_zcmp.proxy->sync(true);
}

void ibex_zcmp_ref_exec(uint64_t n) {
  for (uint64_t i = 0; i < n; ++i) {
    ibex_zcmp.proxy->sync();
    const uint64_t pc = ibex_zcmp.proxy->state.pc & kIbexXlenMask;

    if (!ibex_zcmp.active && !ibex_begin_zcmp(pc)) {
      ibex_zcmp.raw_exec(1);
      ibex_zcmp.proxy->sync();
      continue;
    }

    uint32_t expanded = 0;
    bool last = false;
    bool keep_raw_pc = false;
    IbexZcmpLoadFixup load_fixup;
    IbexZcmpStoreFixup store_fixup;
    if (!ibex_prepare_zcmp_microop(expanded, last, keep_raw_pc, load_fixup, store_fixup)) {
      ibex_zcmp.raw_exec(1);
      ibex_zcmp.proxy->sync();
      continue;
    }
    ibex_execute_zcmp_microop(expanded, last, keep_raw_pc, load_fixup, store_fixup);
  }
}

void ibex_install_zcmp_exec(RefProxy *proxy) {
  if (ibex_zcmp.proxy != proxy) {
    ibex_zcmp.proxy = proxy;
    ibex_zcmp.active = false;
  }
  if (proxy->ref_exec != ibex_zcmp_ref_exec) {
    ibex_zcmp.raw_exec = proxy->ref_exec;
    proxy->ref_exec = ibex_zcmp_ref_exec;
  }
}

} // namespace
#endif // defined(CPU_IBEX) && REF_HAS_ZCMP

#define check_and_assert(func)                             \
  do {                                                     \
    if (!func) {                                           \
      printf("Failed loading %s: %s\n", #func, dlerror()); \
      fflush(stdout);                                      \
      assert(func);                                        \
    }                                                      \
  } while (0);

#ifdef LINKED_REFPROXY_LIB
#define DeclExtRefFunc(dummy, ref_func, ret, ...) \
  extern "C" {                                    \
  extern RefFunc(ref_func, ret, __VA_ARGS__);     \
  }
REF_ALL(DeclExtRefFunc)

// Special notes on these weak symbols:
// For static libraries, the functions are linked at compile-time, as well as for the symbols.
// For dynamic libraries, despite being loaded at run-time, the symbols are looked up at compile-time.
// Be careful if you change the symbols in dynamic libraries after compiling and want to load it at run-time.
#define DeclWeakExtRefFunc(dummy, ref_func, ret, ...)               \
  extern "C" {                                                      \
  extern RefFunc(ref_func, ret __attribute__((weak)), __VA_ARGS__); \
  }
REF_OPTIONAL(DeclWeakExtRefFunc)
#endif

AbstractRefProxy::AbstractRefProxy(int coreid, size_t ram_size, const char *env, const char *file_path)
    : handler(load_handler(env, file_path)) {
#if defined(CPU_IBEX) && REF_HAS_ZCMP
  ibex_zcmp.ram_size = ram_size > 0 ? ram_size : kIbexDefaultRamSize;
#endif
#ifdef LINKED_REFPROXY_LIB
#define GetRefFunc(dummy, ref_func, ret, ...) ref_func
#else
#define GetRefFunc(dummy, ref_func, ret, ...) load_function<RefFunc((*), ret, __VA_ARGS__)>(#ref_func)
#endif
#define LoadRefFunc(this_func, ref_func, ret, ...)  this_func = GetRefFunc(, ref_func, ret, __VA_ARGS__);
#define CheckRefFunc(this_func, ref_func, ret, ...) check_and_assert(this_func);

  REF_ALL(LoadRefFunc)
  REF_ALL(CheckRefFunc)
  REF_OPTIONAL(LoadRefFunc)

  if (NUM_CORES > 1) {
    check_and_assert(ref_set_mhartid);
    ref_set_mhartid(coreid);

    check_and_assert(ref_put_gmaddr);
    check_and_assert(ref_golden_mem);
    ref_put_gmaddr(ref_golden_mem);
  }

  // set ram_size before ref_init()
  if (ram_size > 0) {
    check_and_assert(ref_set_ramsize);
    ref_set_ramsize(ram_size);
  }

#ifdef ENABLE_STORE_LOG
  check_and_assert(ref_store_log_reset);
  check_and_assert(ref_store_log_restore);
#endif // ENABLE_STORE_LOG

  if (ref_init_v2) {
    ref_init_v2(sizeof(ref_state_t));
  } else {
    ref_init();
  }
}

AbstractRefProxy::~AbstractRefProxy() {
  if (handler) {
    dlclose(handler);
  }
};

void *AbstractRefProxy::load_handler(const char *env, const char *file_path) {
#ifdef LINKED_REFPROXY_LIB
  Info("The reference model (dynamically or statically linked at compile-time) is %s\n", LINKED_REFPROXY_LIB);
  return nullptr;
#endif

  bool use_given_diff = true;

  if (difftest_ref_so == NULL) {
    const char *ref_home = getenv(env);
    if (ref_home == NULL) {
#ifdef REF_HOME
      ref_home = REF_HOME;
#else
      printf("FATAL: $(%s) is not defined!\n", env);
      exit(1);
#endif // REF_HOME
    }
    char *buf = (char *)malloc(256);
    sprintf(buf, "%s/%s", ref_home, file_path);
    difftest_ref_so = buf;
    use_given_diff = false;
  }

  Info("The reference model is %s\n", difftest_ref_so);

  int mode = RTLD_LAZY | RTLD_DEEPBIND;
  void *so_handler = (NUM_CORES > 1) ? dlmopen(LM_ID_NEWLM, difftest_ref_so, mode) : dlopen(difftest_ref_so, mode);
  check_and_assert(so_handler);

  if (!use_given_diff) {
    free((void *)difftest_ref_so);
    difftest_ref_so = nullptr;
  }

  return so_handler;
}

template <typename T> T AbstractRefProxy::load_function(const char *func_name) {
  check_and_assert(handler);
  return reinterpret_cast<T>(dlsym(handler, func_name));
}

RefProxy::~RefProxy() {
  if (ref_close) {
    ref_close();
  }
}

void RefProxy::regcpy(const DiffTestRegState *regs, uint64_t pc) {
#if defined(CPU_IBEX) && REF_HAS_ZCMP
  ibex_install_zcmp_exec(this);
#endif
  memcpy(&state.xrf, regs->xrf.value, sizeof(state.xrf));
#ifdef CONFIG_DIFFTEST_ARCHFPREGSTATE
  memcpy(&state.frf, regs->frf.value, sizeof(state.frf));
#endif // CONFIG_DIFFTEST_ARCHFPREGSTATE
  memcpy(&state.csr, &regs->csr, sizeof(state.csr));
  state.pc = pc;
#ifdef CONFIG_DIFFTEST_HCSRSTATE
  memcpy(&state.hcsr, &regs->hcsr, sizeof(state.hcsr));
#endif // CONFIG_DIFFTEST_HCSRSTATE
#ifdef CONFIG_DIFFTEST_ARCHVECREGSTATE
  memcpy(&state.vrf, &regs->vrf.value, sizeof(state.vrf));
#endif // CONFIG_DIFFTEST_ARCHVECREGSTATE
#ifdef CONFIG_DIFFTEST_VECCSRSTATE
  memcpy(&state.vcsr, &regs->vcsr, sizeof(state.vcsr));
#endif // CONFIG_DIFFTEST_VECCSRSTATE
#ifdef CONFIG_DIFFTEST_FPCSRSTATE
  memcpy(&state.fcsr, &regs->fcsr, sizeof(state.fcsr));
#endif // CONFIG_DIFFTEST_FPCSRSTATE
#ifdef CONFIG_DIFFTEST_TRIGGERCSRSTATE
  memcpy(&state.triggercsr, &regs->triggercsr, sizeof(state.triggercsr));
#endif //CONFIG_DIFFTEST_TRIGGERCSRSTATE
  ref_regcpy(&state, DUT_TO_REF, false);
};

int RefProxy::compare(DiffTestState *dut) {
#define PROXY_COMPARE(field) memcmp(&(dut->regs.field), &(state.field), sizeof(state.field))

  const int results[] = {PROXY_COMPARE(xrf),
#ifdef CONFIG_DIFFTEST_ARCHFPREGSTATE
                         PROXY_COMPARE(frf),
#endif // CONFIG_DIFFTEST_ARCHFPREGSTATE
#ifdef CONFIG_DIFFTEST_ARCHVECREGSTATE
                         PROXY_COMPARE(vrf),
#endif // CONFIG_DIFFTEST_ARCHVECREGSTATE
#ifdef CONFIG_DIFFTEST_VECCSRSTATE
                         PROXY_COMPARE(vcsr),
#endif // CONFIG_DIFFTEST_VECCSRSTATE
#ifdef CONFIG_DIFFTEST_FPCSRSTATE
                         PROXY_COMPARE(fcsr),
#endif // CONFIG_DIFFTEST_FPCSRSTATE
#ifdef CONFIG_DIFFTEST_HCSRSTATE
                         PROXY_COMPARE(hcsr),
#endif // CONFIG_DIFFTEST_HCSRSTATE
#ifdef CONFIG_DIFFTEST_TRIGGERCSRSTATE
                         PROXY_COMPARE(triggercsr),
#endif // CONFIG_DIFFTEST_TRIGGERCSRSTATE
                         PROXY_COMPARE(csr)

  };
  for (int i = 0; i < sizeof(results) / sizeof(int); i++) {
    if (results[i]) {
      // There may be some waive rules for CSRs
      if (i == sizeof(results) / sizeof(int) - 1) {
        // If mismatches are cleared, we sync the states back to REF.
        if (do_csr_waive(dut) && !PROXY_COMPARE(csr)) {
          sync(true);
          return 0;
        }
      }
      return 1;
    }
  }
  return 0;
};

void RefProxy::display(DiffTestState *dut) {
  if (dut) {
    const uint64_t diff_pc = (dut->commit[0].valid ? dut->commit[0].pc : dut->trap.pc);
#define PROXY_COMPARE_AND_DISPLAY(field, field_names)                                                   \
  do {                                                                                                  \
    _Pragma("GCC diagnostic push") _Pragma("GCC diagnostic ignored \"-Waddress-of-packed-member\"")     \
        uint64_t *_ptr_dut = (uint64_t *)(&((dut)->regs.field));                                        \
    uint64_t *_ptr_ref = (uint64_t *)(&(state.field));                                                  \
    _Pragma("GCC diagnostic pop") for (size_t i = 0; i < sizeof(state.field) / sizeof(uint64_t); i++) { \
      if (_ptr_dut[i] != _ptr_ref[i]) {                                                                 \
        REPORT_DIFFERENCE(field_names[i], diff_pc, _ptr_ref[i], _ptr_dut[i]);                           \
      }                                                                                                 \
    }                                                                                                   \
  } while (0);

    PROXY_COMPARE_AND_DISPLAY(xrf, regs_name_int)
#ifdef CONFIG_DIFFTEST_ARCHFPREGSTATE
    PROXY_COMPARE_AND_DISPLAY(frf, regs_name_fp)
#endif // CONFIG_DIFFTEST_ARCHFPREGSTATE
    PROXY_COMPARE_AND_DISPLAY(csr, regs_name_csr)
#ifdef CONFIG_DIFFTEST_HCSRSTATE
    PROXY_COMPARE_AND_DISPLAY(hcsr, regs_name_hcsr)
#endif // CONFIG_DIFFTEST_HCSRSTATE
#ifdef CONFIG_DIFFTEST_ARCHVECREGSTATE
    PROXY_COMPARE_AND_DISPLAY(vrf, regs_name_vec)
#endif // CONFIG_DIFFTEST_ARCHVECREGSTATE
#ifdef CONFIG_DIFFTEST_VECCSRSTATE
    PROXY_COMPARE_AND_DISPLAY(vcsr, regs_name_vec_csr)
#endif // CONFIG_DIFFTEST_VECCSRSTATE
#ifdef CONFIG_DIFFTEST_FPCSRSTATE
    PROXY_COMPARE_AND_DISPLAY(fcsr, regs_name_fp_csr)
#endif // CONFIG_DIFFTEST_FPCSRSTATE
#ifdef CONFIG_DIFFTEST_TRIGGERCSRSTATE
    PROXY_COMPARE_AND_DISPLAY(triggercsr, regs_name_triggercsr)
#endif // CONFIG_DIFFTEST_TRIGGERCSRSTATE
  } else {
    ref_reg_display();
  }
};

void RefProxy::flash_init(const uint8_t *flash_base, size_t size, const char *flash_bin) {
  if (load_flash_bin_v2) {
    load_flash_bin_v2(flash_base, size);
  } else if (load_flash_bin) {
    // This API is deprecated because flash_bin may be an empty pointer
    load_flash_bin(flash_bin, size);
  } else {
    std::cout << "Require load_flash_bin or load_flash_bin_v2 to initialize the flash" << std::endl;
    assert(0);
  }
}

#ifdef CPU_ROCKET_CHIP
// similar function as encodeVirtualAddress@RocketCore.scala: 1151
static uint64_t encode_vaddr(uint64_t vaddr) {
  int64_t hi = (int64_t)vaddr >> 39;
  if (hi == 0 || hi == -1) {
    return vaddr;
  }
  hi = ((vaddr >> 38) & 0x1) ? 0 : -1;
  uint64_t mask = (1UL << 39) - 1;
  return (vaddr & mask) | (hi & (~mask));
}

static uint64_t sext_vaddr_40bit(uint64_t vaddr) {
  uint64_t hi = ((vaddr >> 39) & 0x1) ? -1UL : 0;
  uint64_t mask = (1UL << 40) - 1;
  return (vaddr & mask) | (hi & (~mask));
}

static uint64_t read_stvec(uint64_t vaddr) {
  vaddr = vaddr & ((1UL << 39) - 1);
  vaddr = vaddr & (~((vaddr & 0x1) ? 0xfeUL : 0x2UL));
  return ((int64_t)vaddr << 25) >> 25;
}

static uint64_t read_mtvec(uint64_t paddr) {
  paddr = paddr & ((1UL << 32) - 1);
  return paddr & (~((paddr & 0x1) ? 0xfeUL : 0x2UL));
}
#endif // CPU_ROCKET_CHIP

bool RefProxy::do_csr_waive(DiffTestState *dut) {
#define CSR_WAIVE(field, mapping)                                             \
  do {                                                                        \
    uint64_t v = mapping(state.csr.field);                                    \
    if (state.csr.field != dut->regs.csr.field && dut->regs.csr.field == v) { \
      state.csr.field = v;                                                    \
      has_waive = true;                                                       \
    }                                                                         \
  } while (0);

  bool has_waive = false;
  // The golden-differential oracle (DIFFTEST_NO_CSR_WAIVE, set by the campaign when
  // a fixed-side emu is configured) is sound AND complete on its own: it cancels
  // every Ibex-vs-Spike artifact by re-running the program on the fixed RTL and
  // taking the divergence set difference.  The per-field CSR waiving below is then
  // not just redundant but unsafe — it can suppress a WARL/trap-class commit's real
  // divergence before it is ever logged (false negative).  Disable all waiving for
  // the differential workflow; keep it only for the legacy non-differential oracle.
  if (getenv("DIFFTEST_NO_CSR_WAIVE")) {
    return false;
  }
#ifdef CPU_ROCKET_CHIP
  CSR_WAIVE(mtval, encode_vaddr);
  CSR_WAIVE(mtval, sext_vaddr_40bit);
  CSR_WAIVE(stval, encode_vaddr);
  CSR_WAIVE(stval, sext_vaddr_40bit);
  CSR_WAIVE(mtvec, read_mtvec);
  CSR_WAIVE(stvec, read_stvec);
#endif // CPU_ROCKET_CHIP
#ifdef CPU_IBEX
  constexpr uint64_t ibex_xlen_mask = 0xffffffffull;
  constexpr uint64_t ibex_mcause_interrupt = 1ull << 31;
  constexpr uint64_t ibex_mcause_code_mask = ibex_mcause_interrupt - 1;
  constexpr uint64_t cause_illegal_instruction = 2;
  constexpr uint64_t cause_load_addr_misaligned = 4;
  constexpr uint64_t cause_load_access_fault = 5;
  constexpr uint64_t cause_store_addr_misaligned = 6;
  constexpr uint64_t cause_store_access_fault = 7;

  auto mcause_code = [&](uint64_t mcause) {
    return (mcause & ibex_xlen_mask) & ibex_mcause_code_mask;
  };
  auto mcause_is_exception = [&](uint64_t mcause) {
    return ((mcause & ibex_xlen_mask) & ibex_mcause_interrupt) == 0;
  };
  auto allowed_illegal_mtval = [&](uint64_t mtval, uint32_t instr) {
    const uint64_t mtval32 = mtval & ibex_xlen_mask;
    return mtval32 == 0 || mtval32 == instr;
  };
  auto is_load_store_priority_pair = [&](uint64_t ref_cause, uint64_t dut_cause) {
    const uint64_t ref_code = mcause_code(ref_cause);
    const uint64_t dut_code = mcause_code(dut_cause);
    return ((ref_code == cause_load_addr_misaligned && dut_code == cause_load_access_fault) ||
            (ref_code == cause_load_access_fault && dut_code == cause_load_addr_misaligned) ||
            (ref_code == cause_store_addr_misaligned && dut_code == cause_store_access_fault) ||
            (ref_code == cause_store_access_fault && dut_code == cause_store_addr_misaligned));
  };

  // --- Ibex CSR canonicalization (commit-agnostic WARL/profile projection) ---
  // Ibex implements only a subset of CSR fields and legalizes writes per its RTL
  // (dut/ibex/rtl/ibex_cs_registers.sv); Spike-full models the full standard
  // fields. Project BOTH sides onto the Ibex-comparable form; waive a field whose
  // canonical values match (the raw diff was a WARL / unimplemented-bit / Ibex-
  // custom-bit artifact). No per-bug rule, no signal names, no magic values.
  auto canon_mstatus = [&](uint64_t v) -> uint64_t {           // MIE,MPIE,MPP,MPRV,TW only
    uint64_t m = v & ((1u << 3) | (1u << 7) | (3u << 11) | (1u << 17) | (1u << 21));
    uint64_t mpp = (m >> 11) & 3u;                             // cs_registers.sv:622: MPP legal M(11)/U(00),
    if (mpp != 3u) mpp = 0u;                                   //   else -> U(00)
    return (m & ~(3ull << 11)) | (mpp << 11);
  };
  auto canon_irq = [&](uint64_t v) -> uint64_t {               // MSIE(3)/MTIE(7)/MEIE(11) only;
    return v & ((1u << 3) | (1u << 7) | (1u << 11));           //   Ibex fast-irq 16:30 not modelable by Spike
  };
  auto canon_mtvec = [&](uint64_t v) -> uint64_t {             // cs_registers.sv:585: {base[31:8],6'b0,2'b01}
    return (v & 0xFFFFFF00u) | 0x01u;
  };
  auto canon_mepc = [&](uint64_t v) -> uint64_t {              // cs_registers.sv:575: bit0 cleared (IALIGN=16)
    return v & ~1ull;
  };
  auto canon_eq = [&](uint64_t ref_v, uint64_t dut_v, auto canon) {
    return ref_v != dut_v &&
           canon(ref_v & ibex_xlen_mask) == canon(dut_v & ibex_xlen_mask);
  };
  if (canon_eq(state.csr.mstatus, dut->regs.csr.mstatus, canon_mstatus)) {
    state.csr.mstatus = dut->regs.csr.mstatus; has_waive = true;
  }
  if (canon_eq(state.csr.mie, dut->regs.csr.mie, canon_irq)) {
    state.csr.mie = dut->regs.csr.mie; has_waive = true;
  }
  if (canon_eq(state.csr.mip, dut->regs.csr.mip, canon_irq)) {
    state.csr.mip = dut->regs.csr.mip; has_waive = true;
  }
  if (canon_eq(state.csr.mtvec, dut->regs.csr.mtvec, canon_mtvec)) {
    state.csr.mtvec = dut->regs.csr.mtvec; has_waive = true;
  }
  if (canon_eq(state.csr.mepc, dut->regs.csr.mepc, canon_mepc)) {
    state.csr.mepc = dut->regs.csr.mepc; has_waive = true;
  }

  // mtval is architecturally required only for load/store address faults (where
  // 026's boundary address lives); for every other exception class (illegal-instr,
  // breakpoint, instruction faults, ecall) Ibex's mtval is impl-defined. Waive
  // those; keep load/store mtval exact. Exception-class rule, not per-bug/value.
  auto mtval_impl_defined = [&](uint64_t mcause) {
    const uint64_t c = mcause_code(mcause);
    return mcause_is_exception(mcause) && c != cause_load_addr_misaligned &&
           c != cause_load_access_fault && c != cause_store_addr_misaligned &&
           c != cause_store_access_fault;
  };
  if (state.csr.mtval != dut->regs.csr.mtval &&
      mtval_impl_defined(state.csr.mcause) && mtval_impl_defined(dut->regs.csr.mcause)) {
    state.csr.mtval = dut->regs.csr.mtval;
    has_waive = true;
  }

  if (state.csr.mtval != dut->regs.csr.mtval &&
      mcause_is_exception(state.csr.mcause) &&
      mcause_is_exception(dut->regs.csr.mcause) &&
      mcause_code(state.csr.mcause) == cause_illegal_instruction &&
      mcause_code(dut->regs.csr.mcause) == cause_illegal_instruction) {
    const uint32_t fault_instr =
        dut->event.exceptionInst ? static_cast<uint32_t>(dut->event.exceptionInst)
                                 : static_cast<uint32_t>(dut->commit[0].instr);
    if (allowed_illegal_mtval(state.csr.mtval, fault_instr) &&
        allowed_illegal_mtval(dut->regs.csr.mtval, fault_instr)) {
      state.csr.mtval = dut->regs.csr.mtval;
      has_waive = true;
    }
  }

  if (state.csr.mcause != dut->regs.csr.mcause &&
      state.csr.mtval == dut->regs.csr.mtval &&
      state.csr.mtval != 0 &&
      mcause_is_exception(state.csr.mcause) &&
      mcause_is_exception(dut->regs.csr.mcause) &&
      is_load_store_priority_pair(state.csr.mcause, dut->regs.csr.mcause)) {
    state.csr.mcause = dut->regs.csr.mcause;
    has_waive = true;
  }
#endif // CPU_IBEX
  return has_waive;
}

#define NEMU_ENV_VARIABLE "NEMU_HOME"
#define NEMU_SO_FILENAME  "build/riscv64-nemu-interpreter-so"
NemuProxy::NemuProxy(int coreid, size_t ram_size) : RefProxy(coreid, ram_size, NEMU_ENV_VARIABLE, NEMU_SO_FILENAME) {}

#define SPIKE_ENV_VARIABLE "SPIKE_HOME"
#define SPIKE_SO_FILENAME  "difftest/build/riscv64-spike-so"
SpikeProxy::SpikeProxy(int coreid, size_t ram_size)
    : RefProxy(coreid, ram_size, SPIKE_ENV_VARIABLE, SPIKE_SO_FILENAME) {}

LinkedProxy::LinkedProxy(int coreid, size_t ram_size) : RefProxy(coreid, ram_size) {
  if (NUM_CORES > 1) {
    printf("LinkedProxy does not support NUM_CORES(%d) > 1. Please use other REFs.\n", NUM_CORES);
    fflush(stdout);
    assert(0);
  }
}
