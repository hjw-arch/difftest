/***************************************************************************************
* Copyright (c) 2020-2025 Institute of Computing Technology, Chinese Academy of Sciences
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

#include "emu.h"
#include "compress.h"
#include "device.h"
#include "flash.h"
#include "lightsss.h"
#include "ram.h"
#include "remote_bitbang.h"
#include "sdcard.h"
#ifdef DELTA_COVER
#include <cstdlib>
#include <filesystem>
#include <string>
#include <system_error>
#endif
#include <getopt.h>
#include <signal.h>
#include <sys/resource.h>
#ifndef CONFIG_NO_DIFFTEST
#include "difftest.h"
#include "goldenmem.h"
#include "refproxy.h"
#endif // CONFIG_NO_DIFFTEST
#ifdef ENABLE_RUNHEAD
#include "runahead.h"
#endif
#ifdef ENABLE_CHISEL_DB
#include "chisel_db.h"
#endif
#ifdef ENABLE_IPC
#include <sys/stat.h>
#endif
#ifdef PLUGIN_SIMFRONTEND
#include "simfrontend.h"
#endif // PLUGIN_SIMFRONTEND

extern remote_bitbang_t *jtag;

#ifdef DELTA_COVER
namespace {
#ifndef DELTA_COVER_NUM_DT_GROUPS_VALUE
#define DELTA_COVER_NUM_DT_GROUPS_VALUE 3
#endif
#ifndef DELTA_COVER_STATE_BITS_VALUE
#define DELTA_COVER_STATE_BITS_VALUE 12
#endif
#ifndef DELTA_COVER_HAS_IO_STATE_VALUE
#define DELTA_COVER_HAS_IO_STATE_VALUE 0
#endif
#ifndef DELTA_COVER_IO_STATE_BITS_VALUE
#define DELTA_COVER_IO_STATE_BITS_VALUE 1
#endif
#ifndef DELTA_COVER_IO_STATE_FIELD_BITS_VALUE
#define DELTA_COVER_IO_STATE_FIELD_BITS_VALUE DELTA_COVER_STATE_BITS_VALUE
#endif
constexpr const char *kDeltaCoverPairId = "ibex_fix_009_secure_false_mem_resp";
constexpr const char *kDeltaCoverBuggySha = "b94364ab5808833bfab228f9c35d7852795866fd";
constexpr const char *kDeltaCoverFixedSha = "5977d4e3a0433e96d43a9225bae941a216ecac8e";
constexpr size_t kDeltaCoverNumDtGroups = DELTA_COVER_NUM_DT_GROUPS_VALUE;
constexpr size_t kDeltaCoverStateBits = DELTA_COVER_STATE_BITS_VALUE;
constexpr bool kDeltaCoverHasIoState = DELTA_COVER_HAS_IO_STATE_VALUE != 0;
constexpr size_t kDeltaCoverIoStateBits =
    kDeltaCoverHasIoState ? DELTA_COVER_IO_STATE_BITS_VALUE : 0;
constexpr size_t kDeltaCoverIoStateFieldBits =
    kDeltaCoverHasIoState ? DELTA_COVER_IO_STATE_FIELD_BITS_VALUE : 1;
constexpr size_t kDeltaCoverIoStateFields =
    kDeltaCoverHasIoState
        ? (kDeltaCoverIoStateBits / kDeltaCoverIoStateFieldBits)
        : 0;
constexpr size_t kDeltaCoverDtgStateBits =
    kDeltaCoverNumDtGroups * kDeltaCoverStateBits;
constexpr size_t kDeltaCoverDtgStateBytes =
    (kDeltaCoverDtgStateBits + 7) / 8;
constexpr size_t kDeltaCoverIoStateBytes =
    (kDeltaCoverIoStateBits + 7) / 8;
constexpr size_t kDeltaCoverGroupStateBytes =
    (kDeltaCoverStateBits + 7) / 8;
constexpr size_t kDeltaCoverIoStateFieldBytes =
    (kDeltaCoverIoStateFieldBits + 7) / 8;
constexpr size_t COVER_COUNTER_BYTES = 4;
constexpr size_t COVER_COUNTER_STREAM_BITS = COVER_COUNTER_BYTES * 8;
constexpr size_t COVER_COUNTER_PORT_BITS = 30;
constexpr size_t COVER_COMMIT_VALID_BITS = 1;
constexpr size_t COVER_COMMIT_VALID_BYTES = 1;
constexpr size_t COVER_COMMIT_PC_BITS = 32;
constexpr size_t COVER_COMMIT_PC_BYTES = 4;
constexpr size_t COVER_COMMIT_INSN_BITS = 32;
constexpr size_t COVER_COMMIT_INSN_BYTES = 4;
constexpr size_t COVER_COMMIT_ORDER_BITS = 64;
constexpr size_t COVER_COMMIT_ORDER_BYTES = 8;
constexpr size_t COVER_STATE_ROW_BYTES =
    (5 * kDeltaCoverDtgStateBytes) +
    kDeltaCoverIoStateBytes +
    ((7 + (2 * kDeltaCoverNumDtGroups)) * COVER_COUNTER_BYTES) +
    COVER_COMMIT_VALID_BYTES +
    COVER_COMMIT_PC_BYTES +
    COVER_COMMIT_INSN_BYTES +
    COVER_COMMIT_ORDER_BYTES;

static_assert(kDeltaCoverDtgStateBits > 0, "Delta cover state width must be non-zero");
static_assert(kDeltaCoverDtgStateBits <= 64,
              "cover stream writer expects a scalar Verilator state bus");
static_assert(kDeltaCoverNumDtGroups <= 3,
              "ibex difftest cover stream writer supports up to three DT groups");
static_assert(!kDeltaCoverHasIoState || kDeltaCoverIoStateBits > 0,
              "io_state width must be non-zero when enabled");
static_assert(!kDeltaCoverHasIoState || kDeltaCoverIoStateFieldBits > 0,
              "io_state field width must be non-zero when enabled");
static_assert(!kDeltaCoverHasIoState ||
                  kDeltaCoverIoStateBits % kDeltaCoverIoStateFieldBits == 0,
              "io_state width must be a multiple of its field width");

constexpr uint64_t bit_mask(size_t bits) {
  return bits >= 64 ? ~uint64_t{0} : ((uint64_t{1} << bits) - 1);
}

constexpr uint64_t kDeltaCoverDtgStateMask = bit_mask(kDeltaCoverDtgStateBits);

#ifdef VERILATOR
template <typename Tag, typename Tag::type M>
struct PrivateMemberAccess {
  friend typename Tag::type get_verilator_dut_member(Tag) {
    return M;
  }
};

struct VerilatorDutMember {
  using type = VSimTop *VerilatorSim::*;
  friend type get_verilator_dut_member(VerilatorDutMember);
};

template struct PrivateMemberAccess<VerilatorDutMember, &VerilatorSim::dut>;

VSimTop *get_verilator_dut(Simulator *sim) {
  auto *verilator = dynamic_cast<VerilatorSim *>(sim);
  if (!verilator) {
    printf("[ERROR] --cover-state-out requires a Verilator simulator.\n");
    exit(1);
  }
  return verilator->*get_verilator_dut_member(VerilatorDutMember{});
}
#endif // VERILATOR

void write_manifest_bus(std::ofstream &manifest, const char *name, size_t bits, size_t bytes, bool last) {
  manifest << "    {\"name\":\"" << name << "\",\"bits\":" << bits
           << ",\"bytes\":" << bytes << "}" << (last ? "\n" : ",\n");
}

void write_manifest_group_field(std::ofstream &manifest,
                                const char *prefix,
                                const char *stream_field,
                                size_t group_id,
                                size_t byte_offset,
                                bool &first) {
  if (!first) {
    manifest << ",\n";
  }
  first = false;
  const size_t bit_lo = group_id * kDeltaCoverStateBits;
  const size_t bit_hi = bit_lo + kDeltaCoverStateBits - 1;
  manifest << "    {\"name\":\"" << prefix << "_g" << group_id
           << "\",\"stream_field\":\"" << stream_field
           << "\",\"group_id\":" << group_id
           << ",\"bit_lo\":" << bit_lo
           << ",\"bit_hi\":" << bit_hi
           << ",\"total_field_bits\":" << kDeltaCoverDtgStateBits
           << ",\"byte_offset\":" << byte_offset
           << ",\"bits\":" << kDeltaCoverStateBits
           << ",\"bytes\":" << kDeltaCoverGroupStateBytes << "}";
}

void write_manifest_counter_field(std::ofstream &manifest,
                                  const char *name,
                                  size_t byte_offset,
                                  bool &first) {
  if (!first) {
    manifest << ",\n";
  }
  first = false;
  manifest << "    {\"name\":\"" << name
           << "\",\"bit_lo\":0,\"bit_hi\":" << (COVER_COUNTER_STREAM_BITS - 1)
           << ",\"bits\":" << COVER_COUNTER_STREAM_BITS
           << ",\"port_bits\":" << COVER_COUNTER_PORT_BITS
           << ",\"bytes\":" << COVER_COUNTER_BYTES
           << ",\"byte_offset\":" << byte_offset << "}";
}

void write_manifest_scalar_field(std::ofstream &manifest,
                                 const char *name,
                                 size_t bits,
                                 size_t bytes,
                                 size_t byte_offset,
                                 bool &first) {
  if (!first) {
    manifest << ",\n";
  }
  first = false;
  manifest << "    {\"name\":\"" << name
           << "\",\"bit_lo\":0,\"bit_hi\":" << (bits - 1)
           << ",\"bits\":" << bits
           << ",\"bytes\":" << bytes
           << ",\"byte_offset\":" << byte_offset << "}";
}

void write_manifest_io_state_field(std::ofstream &manifest,
                                   size_t field_id,
                                   size_t io_state_byte_offset,
                                   bool &first) {
  if (!first) {
    manifest << ",\n";
  }
  first = false;
  const size_t bit_lo = field_id * kDeltaCoverIoStateFieldBits;
  const size_t bit_hi = bit_lo + kDeltaCoverIoStateFieldBits - 1;
  manifest << "    {\"name\":\"io_state_m" << field_id
           << "\",\"stream_field\":\"io_state\""
           << ",\"field_id\":" << field_id
           << ",\"bit_lo\":" << bit_lo
           << ",\"bit_hi\":" << bit_hi
           << ",\"total_field_bits\":" << kDeltaCoverIoStateBits
           << ",\"byte_offset\":" << (io_state_byte_offset + (bit_lo / 8))
           << ",\"bits\":" << kDeltaCoverIoStateFieldBits
           << ",\"bytes\":" << kDeltaCoverIoStateFieldBytes << "}";
}

void write_little_endian(std::ofstream &stream, uint64_t value, size_t bytes) {
  char buf[sizeof(uint64_t)];
  for (size_t i = 0; i < bytes; i++) {
    buf[i] = static_cast<char>((value >> (8 * i)) & 0xff);
  }
  stream.write(buf, bytes);
}

void write_little_endian_words(std::ofstream &stream, const uint32_t *words, size_t bytes) {
  for (size_t i = 0; i < bytes; i++) {
    const uint32_t word = words[i / sizeof(uint32_t)];
    const char byte = static_cast<char>((word >> (8 * (i % sizeof(uint32_t)))) & 0xff);
    stream.write(&byte, 1);
  }
}
} // namespace
#endif // DELTA_COVER

Emulator::Emulator(int argc, const char *argv[])
    : dut_ptr(new SIMULATOR), cycles(0), trapCode(STATE_RUNNING), elapsed_time(uptime()) {

#ifdef VERILATOR
#if !defined(VERILATOR_VERSION_INTEGER) || VERILATOR_VERSION_INTEGER < 5026000
  // Large designs may cause segmentation fault due to stack overflow.
  // Legacy versions of Verilator do not automatically set the stack size.
  // Therefore, we set it manually here with a default value.
  const size_t EMU_STACK_SIZE = 32 * 1024 * 1024;
  struct rlimit rlim;
  getrlimit(RLIMIT_STACK, &rlim);
  rlim.rlim_cur = EMU_STACK_SIZE;
  if (setrlimit(RLIMIT_STACK, &rlim)) {
    printf("[warning] cannot set stack size. Large designs may cause SIGSEGV.\n");
  }
#endif
#endif // VERILATOR

  args = parse_args(argc, argv);
#ifdef VERILATOR
  Verilated::commandArgs(argc, argv); // Prepare extra args for TLMonitor
#endif
#ifdef DELTA_COVER
  init_cover_state_stream();
#else
  if (args.cover_state_out) {
    printf("[WARN] --cover-state-out is ignored because DELTA_COVER is not enabled.\n");
  }
#endif

#ifdef ENABLE_CONSTANTIN
  void constantinLoad(const char *cst_file);
  constantinLoad(args.cst_file);
#endif // CONSTANTIN
#ifdef VERILATOR
  // srand
  srand(args.seed);
  srand48(args.seed);
  Verilated::randSeed(args.seed);
  Verilated::randReset(2);
#endif // VERILATOR

  // init remote-bitbang
  if (enable_simjtag) {
    jtag_init();
  }
  // init flash
  init_flash(args.flash_bin);

  if (args.enable_waveform) {
    uint64_t waveform_clock = args.enable_waveform_full ? 2 * args.log_begin : args.log_begin;
    if (args.wave_path != NULL) {
      dut_ptr->waveform_init(waveform_clock, args.wave_path);
    } else {
      dut_ptr->waveform_init(waveform_clock);
    }
  }

#ifdef PLUGIN_SIMFRONTEND
  init_sim_frontend(args.instr_trace);
#endif // PLUGIN_SIMFRONTEND

  // init core
  reset_ncycles(args.reset_cycles);

  // init ram
  uint64_t ram_size = DEFAULT_EMU_RAM_SIZE;
  if (args.ram_size) {
    ram_size = parse_ramsize(args.ram_size);
  }
  // footprints
  if (args.image_as_footprints) {
    if (args.linearized_name) {
      simMemory = new LinearizedFootprintsMemory(args.image, ram_size, args.linearized_name);
    } else {
      simMemory = new FootprintsMemory(args.image, ram_size);
    }
  }
  // normal linear memory
  else {
    if (args.footprints_name) {
      simMemory = new MmapMemoryWithFootprints(args.image, ram_size, args.footprints_name, args.random_mem, args.seed);
    } else {
      init_ram(args.image, ram_size, args.random_mem, args.seed);
#ifdef WITH_DRAMSIM3
      dramsim3_init(args.dramsim3_ini, args.dramsim3_outdir);
#endif
    }
  }

  if (args.gcpt_restore) {
    if (args.overwrite_nbytes_autoset) {
      FILE *fp = fopen(args.gcpt_restore, "rb");
      fseek(fp, 4, SEEK_SET);
      if (fread(&args.overwrite_nbytes, sizeof(uint32_t), 1, fp) != 1) {
        printf("Failed to read overwrite_nbytes from gcpt_restore file %s\n", args.gcpt_restore);
        assert(0);
      }
      fclose(fp);
    }
    overwrite_ram(args.gcpt_restore, args.overwrite_nbytes);
  }

  if (args.copy_ram_offset) {
    copy_ram(args.copy_ram_offset);
  }

#ifdef ENABLE_CHISEL_DB
  init_db(args.dump_db, (args.select_db != NULL), args.select_db);
#endif

  if (args.enable_snapshot || args.snapshot_path) {
    dut_ptr->snapshot_init();

    if (args.snapshot_path) {
      Info("loading from snapshot `%s`...\n", args.snapshot_path);
      snapshot_load(args.snapshot_path);
#ifndef CONFIG_NO_DIFFTEST
      auto cycleCnt = difftest[0]->get_trap_event()->cycleCnt;
      Info("model cycleCnt = %" PRIu64 "\n", cycleCnt);
#endif // CONFIG_NO_DIFFTEST
    }
  }

  // set log time range and log level
  dut_ptr->set_log_begin(args.log_begin);
  dut_ptr->set_log_end(args.log_end);

#ifndef CONFIG_NO_DIFFTEST
  // init difftest
  auto ref_ramsize = args.ram_size ? simMemory->get_size() : 0;
  difftest_init(args.enable_diff, ref_ramsize);

  // init difftest traces
  if (args.trace_name) {
    for (int i = 0; i < NUM_CORES; i++) {
      difftest[i]->set_trace(args.trace_name, args.trace_is_read);
    }
  }
#endif // CONFIG_NO_DIFFTEST

  init_device();

#ifdef ENABLE_RUNAHEAD
  if (args.enable_runahead) {
    runahead_init();
  }
#endif // ENABLE_RUNAHEAD

#ifndef CONFIG_NO_DIFFTEST
#ifdef DEBUG_REFILL
  for (int i = 0; i < NUM_CORES; i++) {
    difftest[i]->set_track_instr(args.track_instr);
  }
#endif
#endif // CONFIG_NO_DIFFTEST

  for (int i = 0; i < NUM_CORES; i++) {
    core_max_instr[i] = args.max_instr;
  }

  //check compiling options for lightSSS
  if (args.enable_fork) {
#ifdef ENABLE_RUNAHEAD
    // Currently, runahead does not work well with fork based snapshot
    assert(!args.enable_runahead);
#endif // ENABLE_RUNAHEAD
    lightsss = new LightSSS;
    FORK_PRINTF("enable fork debugging...\n")
  }

#if VM_COVERAGE == 1
  if (args.dump_coverage) {
    coverage = Verilated::threadContextp()->coveragep();
  }
#endif
}

Emulator::~Emulator() {
  // Simulation ends here, do clean up & display jobs

#if VM_COVERAGE == 1
  // we dump coverage into files at the end
  // since we are not sure when an emu will stop
  // we distinguish multiple dat files by emu start time
  if (args.dump_coverage) {
    save_coverage();
  }
#endif

#ifdef ENABLE_RUNAHEAD
  if (args.enable_runahead) {
    runahead_cleanup(); // remove all checkpoints
  }
#endif // ENABLE_RUNAHEAD

  if (args.enable_fork && !is_fork_child()) {
    bool need_wakeup = trapCode != STATE_GOODTRAP && trapCode != STATE_LIMIT_EXCEEDED && trapCode != STATE_SIG;
    if (need_wakeup) {
      lightsss->wakeup_child(cycles);
    } else {
      lightsss->do_clear();
    }
    delete lightsss;
  }

  // warning: this function may still simulate the circuit
  // simulator resources must be released after this function
  display_stats();
#ifdef DELTA_COVER
  finish_cover_state_stream();
#endif

#ifndef CONFIG_NO_DIFFTEST
  stats.update(difftest[0]->dut);
#endif // CONFIG_NO_DIFFTEST

  simMemory->display_stats();
  delete simMemory;
  simMemory = nullptr;

#ifndef CONFIG_NO_DIFFTEST
  if (args.enable_diff) {
    goldenmem_finish();
  }
#endif // CONFIG_NO_DIFFTEST
  flash_finish();
#ifndef CONFIG_NO_DIFFTEST
  difftest_finish();
#endif // CONFIG_NO_DIFFTEST

  if (args.enable_snapshot && trapCode != STATE_GOODTRAP && trapCode != STATE_LIMIT_EXCEEDED) {
    dut_ptr->snapshot_save(-1); // save all snapshots
  }

#ifdef ENABLE_CHISEL_DB
  if (args.dump_db) {
    save_db(logdb_filename());
  }
#endif

  elapsed_time = uptime() - elapsed_time;

  Info(ANSI_COLOR_BLUE "Seed=%d Guest cycle spent: %'" PRIu64
                       " (this will be different from cycleCnt if emu loads a snapshot)\n" ANSI_COLOR_RESET,
       args.seed, cycles);
  Info(ANSI_COLOR_BLUE "Host time spent: %'dms\n" ANSI_COLOR_RESET, elapsed_time);

  if (enable_simjtag) {
    delete jtag;
  }

  delete dut_ptr;
}

inline void Emulator::reset_ncycles(size_t cycles) {
  if (args.trace_name && args.trace_is_read) {
    return;
  }
  for (int i = 0; i < cycles; i++) {
    dut_ptr->set_reset(1);

#ifdef VERILATOR
    dut_ptr->set_clock(1);
    dut_ptr->step();
#endif // VERILATOR

    if (args.enable_waveform && args.enable_waveform_full && args.log_begin == 0) {
      dut_ptr->waveform_tick();
    }

#ifdef VERILATOR
    dut_ptr->set_clock(0);
    dut_ptr->step();
#endif // VERILATOR

    if (args.enable_waveform && args.enable_waveform_full && args.log_begin == 0) {
      dut_ptr->waveform_tick();
    }

#ifdef GSIM
    dut_ptr->step();
#endif

    dut_ptr->set_reset(0);

#ifdef GSIM
    dut_ptr->step();
#endif // GSIM
  }
}

inline void Emulator::single_cycle() {
  if (args.trace_name && args.trace_is_read) {
    goto end_single_cycle;
  }

#ifdef VERILATOR
  dut_ptr->set_clock(1);
  dut_ptr->step();
#endif // VERILATOR
#ifdef DELTA_COVER
  record_cover_state_cycle();
#endif

  if (args.enable_waveform) {
#if !defined(CONFIG_NO_DIFFTEST) && !defined(CONFIG_DIFFTEST_SQUASH)
    uint64_t cycle = difftest[0]->get_trap_event()->cycleCnt;
#else
    static uint64_t cycle = -1UL;
    cycle++;
#endif
    bool in_range = (args.log_begin <= cycle) && (cycle <= args.log_end);
    if (in_range || force_dump_wave) {
      dut_ptr->waveform_tick();
    }
  }

#ifdef WITH_DRAMSIM3
  dramsim3_step();
#endif

#ifdef GSIM
  dut_ptr->step();
#endif // GSIM

  dut_ptr->step_uart();

#ifdef VERILATOR
  dut_ptr->set_clock(0);
  dut_ptr->step();
#endif // VERILATOR

  if (args.enable_waveform && args.enable_waveform_full) {
#if !defined(CONFIG_NO_DIFFTEST) && !defined(CONFIG_DIFFTEST_MERGE)
    uint64_t cycle = difftest[0]->get_trap_event()->cycleCnt;
#else
    static uint64_t cycle = -1UL;
    cycle++;
#endif
    bool in_range = (args.log_begin <= cycle) && (cycle <= args.log_end);
    if (in_range || force_dump_wave) {
      dut_ptr->waveform_tick();
    }
  }

end_single_cycle:
  cycles++;
}

int Emulator::tick() {

#ifdef SHOW_SCREEN
  uint32_t t = uptime();
  if (t - lasttime_poll > 100) {
    poll_event();
    lasttime_poll = t;
  }
#endif

  if (args.enable_fork && is_fork_child() && cycles != 0) {
    if (cycles == lightsss->get_end_cycles()) {
      FORK_PRINTF("checkpoint has reached the main process abort point: %lu\n", cycles)
    }
    if (cycles == lightsss->get_end_cycles() + STEP_FORWARD_CYCLES) {
      trapCode = STATE_ABORT;
      return trapCode;
    }
  }

  // cycle limitation
  bool exceed_cycle_limit = false;
#ifdef CONFIG_NO_DIFFTEST
  exceed_cycle_limit = !args.max_cycles;
#else
  for (int i = 0; i < NUM_CORES; i++) {
    auto trap = difftest[i]->get_trap_event();
    if (trap->cycleCnt >= args.max_cycles) {
      exceed_cycle_limit = true;
    }
  }
#endif // CONFIG_NO_DIFFTEST

  if (exceed_cycle_limit) {
    trapCode = STATE_LIMIT_EXCEEDED;
#ifdef FUZZER_LIB
    stats.exit_code = SimExitCode::exceed_limit;
#endif // FUZZER_LIB
    return trapCode;
  }

  // instruction limitation
#ifndef CONFIG_NO_DIFFTEST
  for (int i = 0; i < NUM_CORES; i++) {
    auto trap = difftest[i]->get_trap_event();
    if (trap->instrCnt >= core_max_instr[i]) {
      trapCode = STATE_LIMIT_EXCEEDED;
#ifdef FUZZER_LIB
      stats.exit_code = SimExitCode::exceed_limit;
#endif // FUZZER_LIB
      return trapCode;
    }
  }
#endif // CONFIG_NO_DIFFTEST
  // assertions
  if (assert_count > 0) {
    Info("The simulation stopped. There might be some assertion failed.\n");
    trapCode = STATE_ABORT;
    return trapCode;
  }
  // signals
  if (signal_num != 0) {
    trapCode = STATE_SIG;
  }

  // exit signal: non-zero exit exits the simulation. exit all 1's indicates good.
  uint64_t difftest_exit = dut_ptr->get_difftest_exit();
  if (difftest_exit) {
    if (difftest_exit == -1UL) {
      trapCode = STATE_SIM_EXIT;
    } else {
      Info("The simulation aborted via the top-level exit of 0x%lx.\n", difftest_exit);
      trapCode = STATE_ABORT;
    }
  }

  if (trapCode != STATE_RUNNING) {
    return trapCode;
  }
#ifndef CONFIG_NO_DIFFTEST
  for (int i = 0; i < NUM_CORES; i++) {
    auto trap = difftest[i]->get_trap_event();
    if (trap->instrCnt >= args.warmup_instr) {
      Info("Warmup finished. The performance counters will be dumped and then reset.\n");
      dut_ptr->set_perf_clean(1);
      dut_ptr->set_perf_dump(1);
      args.warmup_instr = -1;
    }
    if (trap->cycleCnt % args.stat_cycles == args.stat_cycles - 1) {
      dut_ptr->set_perf_clean(1);
      dut_ptr->set_perf_dump(1);
    }
#ifdef ENABLE_IPC
    if (trap->instrCnt >= args.ipc_times * args.ipc_interval &&
        args.ipc_last_instr < args.ipc_times * args.ipc_interval) {
      fprintf(args.ipc_file, "%d %f\n", args.ipc_times * args.ipc_interval,
              (float)args.ipc_interval / (cycles - args.ipc_last_cycle));
      args.ipc_times++;
      args.ipc_last_instr = trap->instrCnt;
      args.ipc_last_cycle = cycles;
    }
#endif
    if (args.enable_ref_trace) {
      bool is_debug = difftest[i]->proxy->get_debug();
      if (trap->cycleCnt >= args.log_begin && !is_debug) {
        difftest[i]->proxy->set_debug(true);
      }
      if (trap->cycleCnt >= args.log_end && is_debug) {
        difftest[i]->proxy->set_debug(false);
      }
    }
    if (args.enable_commit_trace) {
      bool is_commit_trace = difftest[i]->get_commit_trace();
      if (trap->cycleCnt >= args.log_begin && !is_commit_trace) {
        difftest[i]->set_commit_trace(true);
      }
      if (trap->cycleCnt >= args.log_end && is_commit_trace) {
        difftest[i]->set_commit_trace(false);
      }
    }
  }
#endif // CONFIG_NO_DIFFTEST

  single_cycle();
#ifdef CONFIG_NO_DIFFTEST
  args.max_cycles--;
#endif // CONFIG_NO_DIFFTEST

  dut_ptr->set_perf_clean(0);
  dut_ptr->set_perf_dump(0);

#ifndef CONFIG_NO_DIFFTEST
  int step = 0;
  if (args.trace_name && args.trace_is_read) {
    step = 1;
    difftest_trace_read();
  } else {
    step = dut_ptr->get_difftest_step();
  }

  static uint64_t stuck_timer = 0;
  if (step) {
    stuck_timer = 0;
  } else {
    stuck_timer++;
    if (stuck_timer >= Difftest::stuck_limit) {
      Info("No difftest check for more than %lu cycles, maybe get stuck.", Difftest::stuck_limit);
      return STATE_ABORT;
    }
  }

  if (args.trace_name && !args.trace_is_read) {
    difftest_trace_write(step);
  }

  trapCode = difftest_nstep(step, args.enable_diff);

  if (trapCode != STATE_RUNNING) {
#ifdef FUZZER_LIB
    if (trapCode == STATE_GOODTRAP) {
      stats.exit_code = SimExitCode::good_trap;
    } else if (trapCode != STATE_FUZZ_COND && trapCode != STATE_SIM_EXIT) {
      stats.exit_code = SimExitCode::bad_trap;
    } else if (stats.exit_code == SimExitCode::unknown) {
      stats.exit_code = SimExitCode::bad_trap;
    }
#endif
    return trapCode;
  }
#endif // CONFIG_NO_DIFFTEST

#ifdef ENABLE_RUNAHEAD
  if (args.enable_runahead) {
    runahead_step();
  }
#endif // ENABLE_RUNAHEAD

  if (args.enable_snapshot) {
    static int snapshot_count = 0;
    uint32_t t = uptime();
    if (trapCode != STATE_GOODTRAP && t - lasttime_snapshot > 1000 * SNAPSHOT_INTERVAL) {
      // save snapshot every 60s
      snapshot_save();
      lasttime_snapshot = t;
      // dump one snapshot to file every 60 snapshots
      snapshot_count++;
      if (snapshot_count == 60) {
        dut_ptr->snapshot_save(0);
        snapshot_count = 0;
      }
    }
  }

#ifdef DEBUG_TILELINK
  if (args.dump_tl_interval != 0) {
    if ((cycles != 0) && (cycles % args.dump_tl_interval == 0)) {
      checkpoint_db(logdb_filename());
    }
  }
#endif

#ifdef ENABLE_IPC
  fclose(args.ipc_file);
#endif

  if (args.enable_fork) {
    static bool have_initial_fork = false;
    uint32_t timer = uptime();
    // check if it's time to fork a checkpoint process
    if (((timer - lasttime_snapshot > args.fork_interval) || !have_initial_fork) && !is_fork_child()) {
      have_initial_fork = true;
      lasttime_snapshot = timer;
      switch (lightsss->do_fork()) {
        case FORK_ERROR: return -1;
        case FORK_CHILD: fork_child_init();
        default: break;
      }
    }
  }
  return 0;
}

int Emulator::is_finished() {
  return
#ifdef VERILATOR
      Verilated::gotFinish() ||
#endif // VERILATOR
      trapCode != STATE_RUNNING;
}

int Emulator::is_good() {
  return is_good_trap();
}

#if VM_COVERAGE == 1
void Emulator::save_coverage() {
  const char *p = create_noop_filename(".coverage.dat");
  Info("dump coverage data to %s...\n", p);
  coverage->write(p);
}
#endif

#ifdef DELTA_COVER
void Emulator::init_cover_state_stream() {
  if (!args.cover_state_out) {
    return;
  }

  std::filesystem::path out_path(args.cover_state_out);
  auto parent = out_path.parent_path();
  if (!parent.empty()) {
    std::error_code ec;
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      printf("[ERROR] failed to create cover state output directory `%s`: %s\n", parent.c_str(), ec.message().c_str());
      exit(1);
    }
  }

  cover_state_stream.open(out_path, std::ios::binary | std::ios::out | std::ios::trunc);
  if (!cover_state_stream) {
    printf("[ERROR] failed to open cover state stream `%s`\n", args.cover_state_out);
    exit(1);
  }
  Info("dump DeltaRTL cover state stream to %s...\n", args.cover_state_out);
}

void Emulator::record_cover_state_cycle() {
  if (!cover_state_stream.is_open()) {
    return;
  }

#ifdef VERILATOR
  VSimTop *top = get_verilator_dut(dut_ptr);
  const uint64_t input_state =
      static_cast<uint64_t>(top->dr_dtg_input_state) & kDeltaCoverDtgStateMask;
  const uint64_t output_state =
      static_cast<uint64_t>(top->dr_dtg_output_state) & kDeltaCoverDtgStateMask;
  const uint64_t ctx_state =
      static_cast<uint64_t>(top->dr_dtg_ctx_state) & kDeltaCoverDtgStateMask;
  const uint64_t resp_state =
      static_cast<uint64_t>(top->dr_dtg_resp_state) & kDeltaCoverDtgStateMask;
  const uint64_t prop_state =
      static_cast<uint64_t>(top->dr_dtg_prop_state) & kDeltaCoverDtgStateMask;
  write_little_endian(cover_state_stream, input_state, kDeltaCoverDtgStateBytes);
  write_little_endian(cover_state_stream, output_state, kDeltaCoverDtgStateBytes);
  write_little_endian(cover_state_stream, ctx_state, kDeltaCoverDtgStateBytes);
  write_little_endian(cover_state_stream, resp_state, kDeltaCoverDtgStateBytes);
  write_little_endian(cover_state_stream, prop_state, kDeltaCoverDtgStateBytes);
#if DELTA_COVER_HAS_IO_STATE_VALUE
#if DELTA_COVER_IO_STATE_BITS_VALUE > 64
  write_little_endian_words(cover_state_stream, top->io_state.data(),
                            kDeltaCoverIoStateBytes);
#else
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->io_state),
                      kDeltaCoverIoStateBytes);
#endif
#endif
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_input_covSum),
                      COVER_COUNTER_BYTES);
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_output_covSum),
                      COVER_COUNTER_BYTES);
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_ctx_covSum),
                      COVER_COUNTER_BYTES);
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_resp_covSum),
                      COVER_COUNTER_BYTES);
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_prop_covSum),
                      COVER_COUNTER_BYTES);
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_input_covSum_g0),
                      COVER_COUNTER_BYTES);
#if DELTA_COVER_NUM_DT_GROUPS_VALUE >= 2
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_input_covSum_g1),
                      COVER_COUNTER_BYTES);
#endif
#if DELTA_COVER_NUM_DT_GROUPS_VALUE >= 3
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_input_covSum_g2),
                      COVER_COUNTER_BYTES);
#endif
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_output_covSum_g0),
                      COVER_COUNTER_BYTES);
#if DELTA_COVER_NUM_DT_GROUPS_VALUE >= 2
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_output_covSum_g1),
                      COVER_COUNTER_BYTES);
#endif
#if DELTA_COVER_NUM_DT_GROUPS_VALUE >= 3
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_output_covSum_g2),
                      COVER_COUNTER_BYTES);
#endif
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->dr_dtg_covSum),
                      COVER_COUNTER_BYTES);
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->io_covSum),
                      COVER_COUNTER_BYTES);
  write_little_endian(cover_state_stream,
                      static_cast<uint64_t>(top->cover_commit_valid != 0),
                      COVER_COMMIT_VALID_BYTES);
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->cover_commit_pc),
                      COVER_COMMIT_PC_BYTES);
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->cover_commit_insn),
                      COVER_COMMIT_INSN_BYTES);
  write_little_endian(cover_state_stream, static_cast<uint64_t>(top->cover_commit_order),
                      COVER_COMMIT_ORDER_BYTES);
  if (!cover_state_stream) {
    printf("[ERROR] failed to write cover state stream at cycle %" PRIu64 "\n", cover_state_cycles);
    exit(1);
  }
  cover_state_cycles++;
#else
  printf("[ERROR] --cover-state-out requires a Verilator simulator.\n");
  exit(1);
#endif
}

void Emulator::finish_cover_state_stream() {
  if (!cover_state_stream.is_open()) {
    return;
  }

  cover_state_stream.close();
  if (!cover_state_stream) {
    printf("[ERROR] failed to close cover state stream `%s`\n", args.cover_state_out);
    exit(1);
  }

  std::string manifest_path = std::string(args.cover_state_out) + ".manifest.json";
  std::ofstream manifest(manifest_path, std::ios::out | std::ios::trunc);
  if (!manifest) {
    printf("[ERROR] failed to open cover state manifest `%s`\n", manifest_path.c_str());
    exit(1);
  }

  manifest << "{\n"
           << "  \"pair_id\":\"" << kDeltaCoverPairId << "\",\n"
           << "  \"buggy_sha\":\"" << kDeltaCoverBuggySha << "\",\n"
           << "  \"fixed_sha\":\"" << kDeltaCoverFixedSha << "\",\n"
           << "  \"num_dt_groups\":" << kDeltaCoverNumDtGroups << ",\n"
           << "  \"state_bits\":" << kDeltaCoverStateBits << ",\n"
           << "  \"total_dr_dtg_width\":" << kDeltaCoverDtgStateBits << ",\n"
           << "  \"io_state_bits\":" << kDeltaCoverIoStateBits << ",\n"
           << "  \"io_state_field_bits\":" << kDeltaCoverIoStateFieldBits << ",\n"
           << "  \"counter_port_bits\":" << COVER_COUNTER_PORT_BITS << ",\n"
           << "  \"buses\": [\n"
           << "  ";
  write_manifest_bus(manifest, "dr_dtg_input_state", kDeltaCoverDtgStateBits,
                     kDeltaCoverDtgStateBytes, false);
  manifest << "  ";
  write_manifest_bus(manifest, "dr_dtg_output_state", kDeltaCoverDtgStateBits,
                     kDeltaCoverDtgStateBytes, false);
  manifest << "  ";
  write_manifest_bus(manifest, "dr_dtg_ctx_state", kDeltaCoverDtgStateBits,
                     kDeltaCoverDtgStateBytes, false);
  manifest << "  ";
  write_manifest_bus(manifest, "dr_dtg_resp_state", kDeltaCoverDtgStateBits,
                     kDeltaCoverDtgStateBytes, false);
  manifest << "  ";
  write_manifest_bus(manifest, "dr_dtg_prop_state", kDeltaCoverDtgStateBits,
                     kDeltaCoverDtgStateBytes, false);
#if DELTA_COVER_HAS_IO_STATE_VALUE
  manifest << "  ";
  write_manifest_bus(manifest, "io_state", kDeltaCoverIoStateBits,
                     kDeltaCoverIoStateBytes, false);
#endif
  manifest << "  ";
  write_manifest_bus(manifest, "dr_dtg_input_covSum", COVER_COUNTER_STREAM_BITS,
                     COVER_COUNTER_BYTES, false);
  manifest << "  ";
  write_manifest_bus(manifest, "dr_dtg_output_covSum", COVER_COUNTER_STREAM_BITS,
                     COVER_COUNTER_BYTES, false);
  manifest << "  ";
  write_manifest_bus(manifest, "dr_dtg_ctx_covSum", COVER_COUNTER_STREAM_BITS,
                     COVER_COUNTER_BYTES, false);
  manifest << "  ";
  write_manifest_bus(manifest, "dr_dtg_resp_covSum", COVER_COUNTER_STREAM_BITS,
                     COVER_COUNTER_BYTES, false);
  manifest << "  ";
  write_manifest_bus(manifest, "dr_dtg_prop_covSum", COVER_COUNTER_STREAM_BITS,
                     COVER_COUNTER_BYTES, false);
  for (size_t group = 0; group < kDeltaCoverNumDtGroups; group++) {
    std::string name = "dr_dtg_input_covSum_g" + std::to_string(group);
    manifest << "  ";
    write_manifest_bus(manifest, name.c_str(), COVER_COUNTER_STREAM_BITS,
                       COVER_COUNTER_BYTES, false);
  }
  for (size_t group = 0; group < kDeltaCoverNumDtGroups; group++) {
    std::string name = "dr_dtg_output_covSum_g" + std::to_string(group);
    manifest << "  ";
    write_manifest_bus(manifest, name.c_str(), COVER_COUNTER_STREAM_BITS,
                       COVER_COUNTER_BYTES, false);
  }
  manifest << "  ";
  write_manifest_bus(manifest, "dr_dtg_covSum", COVER_COUNTER_STREAM_BITS,
                     COVER_COUNTER_BYTES, false);
  manifest << "  ";
  write_manifest_bus(manifest, "io_covSum", COVER_COUNTER_STREAM_BITS,
                     COVER_COUNTER_BYTES, false);
  manifest << "  ";
  write_manifest_bus(manifest, "cover_commit_valid", COVER_COMMIT_VALID_BITS,
                     COVER_COMMIT_VALID_BYTES, false);
  manifest << "  ";
  write_manifest_bus(manifest, "cover_commit_pc", COVER_COMMIT_PC_BITS,
                     COVER_COMMIT_PC_BYTES, false);
  manifest << "  ";
  write_manifest_bus(manifest, "cover_commit_insn", COVER_COMMIT_INSN_BITS,
                     COVER_COMMIT_INSN_BYTES, false);
  manifest << "  ";
  write_manifest_bus(manifest, "cover_commit_order", COVER_COMMIT_ORDER_BITS,
                     COVER_COMMIT_ORDER_BYTES, true);
  manifest << "  ],\n"
           << "  \"fields\": [\n";

  bool first_field = true;
  for (size_t group = 0; group < kDeltaCoverNumDtGroups; group++) {
    write_manifest_group_field(manifest, "dr_dtg_input_state", "dr_dtg_input_state",
                               group, 0, first_field);
  }
  for (size_t group = 0; group < kDeltaCoverNumDtGroups; group++) {
    write_manifest_group_field(manifest, "dr_dtg_output_state", "dr_dtg_output_state",
                               group, kDeltaCoverDtgStateBytes, first_field);
  }
  for (size_t group = 0; group < kDeltaCoverNumDtGroups; group++) {
    write_manifest_group_field(manifest, "dr_dtg_ctx_state", "dr_dtg_ctx_state",
                               group, 2 * kDeltaCoverDtgStateBytes, first_field);
  }
  for (size_t group = 0; group < kDeltaCoverNumDtGroups; group++) {
    write_manifest_group_field(manifest, "dr_dtg_resp_state", "dr_dtg_resp_state",
                               group, 3 * kDeltaCoverDtgStateBytes, first_field);
  }
  for (size_t group = 0; group < kDeltaCoverNumDtGroups; group++) {
    write_manifest_group_field(manifest, "dr_dtg_prop_state", "dr_dtg_prop_state",
                               group, 4 * kDeltaCoverDtgStateBytes, first_field);
  }
  const size_t io_state_offset = 5 * kDeltaCoverDtgStateBytes;
#if DELTA_COVER_HAS_IO_STATE_VALUE
  for (size_t field = 0; field < kDeltaCoverIoStateFields; field++) {
    write_manifest_io_state_field(manifest, field, io_state_offset, first_field);
  }
#endif
  size_t counter_offset = io_state_offset + kDeltaCoverIoStateBytes;
  write_manifest_counter_field(manifest, "dr_dtg_input_covSum", counter_offset, first_field);
  counter_offset += COVER_COUNTER_BYTES;
  write_manifest_counter_field(manifest, "dr_dtg_output_covSum", counter_offset, first_field);
  counter_offset += COVER_COUNTER_BYTES;
  write_manifest_counter_field(manifest, "dr_dtg_ctx_covSum", counter_offset, first_field);
  counter_offset += COVER_COUNTER_BYTES;
  write_manifest_counter_field(manifest, "dr_dtg_resp_covSum", counter_offset, first_field);
  counter_offset += COVER_COUNTER_BYTES;
  write_manifest_counter_field(manifest, "dr_dtg_prop_covSum", counter_offset, first_field);
  counter_offset += COVER_COUNTER_BYTES;
  for (size_t group = 0; group < kDeltaCoverNumDtGroups; group++) {
    std::string name = "dr_dtg_input_covSum_g" + std::to_string(group);
    write_manifest_counter_field(manifest, name.c_str(), counter_offset, first_field);
    counter_offset += COVER_COUNTER_BYTES;
  }
  for (size_t group = 0; group < kDeltaCoverNumDtGroups; group++) {
    std::string name = "dr_dtg_output_covSum_g" + std::to_string(group);
    write_manifest_counter_field(manifest, name.c_str(), counter_offset, first_field);
    counter_offset += COVER_COUNTER_BYTES;
  }
  write_manifest_counter_field(manifest, "dr_dtg_covSum", counter_offset, first_field);
  counter_offset += COVER_COUNTER_BYTES;
  write_manifest_counter_field(manifest, "io_covSum", counter_offset, first_field);
  counter_offset += COVER_COUNTER_BYTES;
  write_manifest_scalar_field(manifest, "cover_commit_valid",
                              COVER_COMMIT_VALID_BITS, COVER_COMMIT_VALID_BYTES,
                              counter_offset, first_field);
  counter_offset += COVER_COMMIT_VALID_BYTES;
  write_manifest_scalar_field(manifest, "cover_commit_pc",
                              COVER_COMMIT_PC_BITS, COVER_COMMIT_PC_BYTES,
                              counter_offset, first_field);
  counter_offset += COVER_COMMIT_PC_BYTES;
  write_manifest_scalar_field(manifest, "cover_commit_insn",
                              COVER_COMMIT_INSN_BITS, COVER_COMMIT_INSN_BYTES,
                              counter_offset, first_field);
  counter_offset += COVER_COMMIT_INSN_BYTES;
  write_manifest_scalar_field(manifest, "cover_commit_order",
                              COVER_COMMIT_ORDER_BITS, COVER_COMMIT_ORDER_BYTES,
                              counter_offset, first_field);
  manifest << "\n"
           << "  ],\n"
           << "  \"row_bytes\":" << COVER_STATE_ROW_BYTES << ",\n"
           << "  \"cycles\":" << cover_state_cycles << ",\n"
           << "  \"encoding\":\"raw\"\n"
           << "}\n";

  if (!manifest) {
    printf("[ERROR] failed to write cover state manifest `%s`\n", manifest_path.c_str());
    exit(1);
  }
  Info("dump DeltaRTL cover state manifest to %s...\n", manifest_path.c_str());
}
#endif

void Emulator::trigger_stat_dump() {
  dut_ptr->set_perf_dump(1);
  if (get_args().force_dump_result) {
    dut_ptr->set_log_end(-1);
  }
  single_cycle();
}

void Emulator::display_stats() {
#ifndef CONFIG_NO_DIFFTEST
  for (int i = 0; i < NUM_CORES; i++) {
    printf("Core %d: ", i);
    uint64_t pc = difftest[i]->get_trap_event()->pc;
    switch (trapCode) {
      case STATE_GOODTRAP:
        eprintf(ANSI_COLOR_GREEN "HIT GOOD TRAP at pc = 0x%" PRIx64 "\n" ANSI_COLOR_RESET, pc);
        break;
      case STATE_BADTRAP: eprintf(ANSI_COLOR_RED "HIT BAD TRAP at pc = 0x%" PRIx64 "\n" ANSI_COLOR_RESET, pc); break;
      case STATE_ABORT: eprintf(ANSI_COLOR_RED "ABORT at pc = 0x%" PRIx64 "\n" ANSI_COLOR_RESET, pc); break;
      case STATE_LIMIT_EXCEEDED:
        eprintf(ANSI_COLOR_YELLOW "EXCEEDING CYCLE/INSTR LIMIT at pc = 0x%" PRIx64 "\n" ANSI_COLOR_RESET, pc);
        break;
      case STATE_SIG:
        eprintf(ANSI_COLOR_YELLOW "SOME SIGNAL STOPS THE PROGRAM at pc = 0x%" PRIx64 "\n" ANSI_COLOR_RESET, pc);
        break;
      case STATE_SIM_EXIT: eprintf(ANSI_COLOR_YELLOW "EXIT at pc = 0x%" PRIx64 "\n" ANSI_COLOR_RESET, pc); break;
      default: eprintf(ANSI_COLOR_RED "Unknown trap code: %d\n", trapCode);
    }

    difftest[i]->display_stats();

#ifdef TRACE_INFLIGHT_MEM_INST
    runahead[i]->memdep_watcher->print_pred_matrix();
#endif
  }
#endif // CONFIG_NO_DIFFTEST

  if (trapCode != STATE_ABORT) {
    trigger_stat_dump();
  }
}

void Emulator::snapshot_save() {
  auto snapshot_write = dut_ptr->snapshot_take();

  long size = simMemory->get_size();
  snapshot_write(&size, sizeof(size));
  if (!simMemory->as_ptr()) {
    printf("simMemory does not support as_ptr\n");
    assert(0);
  }
  snapshot_write(simMemory->as_ptr(), size);

#ifndef CONFIG_NO_DIFFTEST
  auto diff = difftest[0];
  uint64_t cycleCnt = diff->get_trap_event()->cycleCnt;
  snapshot_write(&cycleCnt, sizeof(cycleCnt));

  auto proxy = diff->proxy;
  snapshot_write(&proxy->state, sizeof(proxy->state));

  char *buf = (char *)mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  proxy->mem_init(PMEM_BASE, buf, size, REF_TO_DUT);
  snapshot_write(buf, size);
  munmap(buf, size);

  uint64_t csr_buf[4096];
  proxy->ref_csrcpy(csr_buf, REF_TO_DUT);
  snapshot_write(&csr_buf, sizeof(csr_buf));
#endif // CONFIG_NO_DIFFTEST

  long sdcard_offset;
  if (fp)
    sdcard_offset = ftell(fp);
  else
    sdcard_offset = 0;
  snapshot_write(&sdcard_offset, sizeof(sdcard_offset));
}

void Emulator::snapshot_load(const char *filename) {
  auto snapshot_read = dut_ptr->snapshot_load(filename);

  long size;
  snapshot_read(&size, sizeof(size));
  assert(size == simMemory->get_size());
  if (!simMemory->as_ptr()) {
    printf("simMemory does not support as_ptr\n");
    assert(0);
  }
  snapshot_read(simMemory->as_ptr(), size);

#ifndef CONFIG_NO_DIFFTEST
  auto diff = difftest[0];
  uint64_t *cycleCnt = &(diff->get_trap_event()->cycleCnt);
  snapshot_read(cycleCnt, sizeof(*cycleCnt));

  auto proxy = diff->proxy;
  snapshot_read(&proxy->state, sizeof(proxy->state));
  proxy->ref_regcpy(&proxy->state, DUT_TO_REF, false);

  char *buf = (char *)mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  snapshot_read(buf, size);
  proxy->mem_init(PMEM_BASE, buf, size, DUT_TO_REF);
  munmap(buf, size);

  uint64_t csr_buf[4096];
  snapshot_read(&csr_buf, sizeof(csr_buf));
  proxy->ref_csrcpy(csr_buf, DUT_TO_REF);

  // No one uses snapshot when !has_commit, isn't it?
  diff->set_has_commit();
#endif // CONFIG_NO_DIFFTEST

  long sdcard_offset = 0;
  snapshot_read(&sdcard_offset, sizeof(sdcard_offset));

  if (fp)
    fseek(fp, sdcard_offset, SEEK_SET);
}

void Emulator::fork_child_init() {
  dut_ptr->atClone();

  FORK_PRINTF("the oldest checkpoint start to dump wave and dump nemu log...\n")

  dut_ptr->waveform_init(args.enable_waveform_full ? 2 * cycles : cycles);
  // override output range config, force dump wave
  force_dump_wave = true;
  args.enable_waveform = true;

#ifndef CONFIG_NO_DIFFTEST
#ifdef ENABLE_SIMULATOR_DEBUG_INFO
  // let simulator print debug info
  for (int i = 0; i < NUM_CORES; i++) {
    difftest[i]->proxy->set_debug(true);
  }
#endif
#endif // CONFIG_NO_DIFFTEST
}
