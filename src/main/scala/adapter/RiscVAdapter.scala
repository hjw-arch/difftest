package difftest.adapter

import chisel3._
import difftest._

object RiscVAdapter {
  private def u64(x: UInt): UInt = x.pad(64)
  private def u32(x: UInt): UInt = x.pad(32)
  private def fit(x: UInt, width: Int): UInt =
    if (x.getWidth > width) x(width - 1, 0) else x.pad(width)
  private def bytesToVec(data: UInt, bytes: Int): Vec[UInt] =
    VecInit(Seq.tabulate(bytes) { i => fit(data >> (8 * i), 8) })
  private def u64Pair(lo: UInt, hi: UInt = 0.U): Vec[UInt] =
    VecInit(Seq(u64(lo), u64(hi)))

  def archEvent(
    coreid: UInt,
    valid: Bool,
    interrupt: UInt,
    exception: UInt,
    exceptionPC: UInt,
    exceptionInst: UInt,
    delay: Int = 1,
  ): DiffArchEvent = {
    val diff = DifftestModule(new DiffArchEvent, delay = delay, dontCare = true)
    diff.coreid := coreid
    diff.valid := valid
    diff.interrupt := u32(interrupt)
    diff.exception := u32(exception)
    diff.exceptionPC := u64(exceptionPC)
    diff.exceptionInst := exceptionInst(31, 0)
    diff.hasNMI := false.B
    diff.virtualInterruptIsHvictlInject := false.B
    diff.irToHS := false.B
    diff.irToVS := false.B
    diff
  }

  def trapEvent(
    coreid: UInt,
    hasTrap: Bool,
    cycleCnt: UInt,
    instrCnt: UInt,
    hasWFI: Bool,
    pc: UInt,
  ): DiffTrapEvent = {
    val diff = DifftestModule(new DiffTrapEvent)
    diff.coreid := coreid
    diff.hasTrap := hasTrap
    diff.code := 0.U
    diff.cycleCnt := u64(cycleCnt)
    diff.instrCnt := u64(instrCnt)
    diff.hasWFI := hasWFI
    diff.pc := u64(pc)
    diff
  }

  def instrCommit(
    coreid: UInt,
    index: UInt,
    valid: Bool,
    pc: UInt,
    instr: UInt,
    skip: Bool,
    isRVC: Bool,
    rfwen: Bool,
    fpwen: Bool,
    wpdest: UInt,
    wdest: UInt,
    delayedWb: Bool,
    isExit: Bool,
    robIdx: UInt = 0.U,
    lqIdx: UInt = 0.U,
    sqIdx: UInt = 0.U,
    isLoad: Bool = false.B,
    isStore: Bool = false.B,
    numPhyRegs: Int = 32,
    delay: Int = 1,
  ): DiffInstrCommit = {
    val diff = DifftestModule(new DiffInstrCommit(numPhyRegs), delay = delay, dontCare = true)
    diff.coreid := coreid
    diff.index := index
    diff.valid := valid
    diff.pc := u64(pc)
    diff.instr := instr(31, 0)
    diff.skip := skip
    diff.isRVC := isRVC
    diff.rfwen := rfwen
    diff.fpwen := fpwen
    diff.vecwen := false.B
    diff.v0wen := false.B
    diff.wpdest := wpdest
    diff.wdest := wdest.pad(8)
    diff.otherwpdest := 0.U.asTypeOf(diff.otherwpdest)
    diff.robIdx := fit(robIdx, diff.robIdx.getWidth)
    diff.lqIdx := fit(lqIdx, diff.lqIdx.getWidth)
    diff.sqIdx := fit(sqIdx, diff.sqIdx.getWidth)
    diff.isLoad := isLoad
    diff.isStore := isStore
    diff.nFused := 0.U
    diff.setSpecial(isDelayedWb = delayedWb, isExit = isExit)
    diff
  }

  def loadEvent(
    coreid: UInt,
    index: UInt,
    valid: Bool,
    paddr: UInt,
    opType: UInt,
    isAtomic: Bool,
    isLoad: Bool,
    isVLoad: Bool = false.B,
    delay: Int = 1,
  ): DiffLoadEvent = {
    val diff = DifftestModule(new DiffLoadEvent, delay = delay, dontCare = true)
    diff.coreid := coreid
    diff.index := index
    diff.valid := valid
    diff.paddr := u64(paddr)
    diff.opType := fit(opType, diff.opType.getWidth)
    diff.isAtomic := isAtomic
    diff.isLoad := isLoad
    diff.isVLoad := isVLoad
    diff
  }

  def storeEvent(
    coreid: UInt,
    index: UInt,
    valid: Bool,
    addr: UInt,
    data: UInt,
    mask: UInt,
    pc: UInt,
    robIdx: UInt,
    highData: UInt = 0.U,
    wLine: Bool = false.B,
    vecNeedSplit: Bool = false.B,
    eew: UInt = 0.U,
    offset: UInt = 0.U,
    delay: Int = 1,
  ): DiffStoreEvent = {
    val diff = DifftestModule(new DiffStoreEvent, delay = delay, dontCare = true)
    diff.coreid := coreid
    diff.index := index
    diff.valid := valid
    diff.addr := u64(addr)
    diff.data := u64(data)
    diff.highData := u64(highData)
    diff.mask := fit(mask, diff.mask.getWidth)
    diff.wLine := wLine
    diff.vecNeedSplit := vecNeedSplit
    diff.eew := fit(eew, diff.eew.getWidth)
    diff.offset := fit(offset, diff.offset.getWidth)
    diff.pc := u64(pc)
    diff.robidx := fit(robIdx, diff.robidx.getWidth)
    diff
  }

  def uncacheMMStoreEvent(
    coreid: UInt,
    index: UInt,
    valid: Bool,
    addr: UInt,
    data: UInt,
    mask: UInt,
    delay: Int = 1,
  ): DiffUncacheMMStoreEvent = {
    val diff = DifftestModule(new DiffUncacheMMStoreEvent, delay = delay, dontCare = true)
    diff.coreid := coreid
    diff.index := index
    diff.valid := valid
    diff.addr := u64(addr)
    diff.data := bytesToVec(data, 8)
    diff.mask := fit(mask, diff.mask.getWidth)
    diff
  }

  def sbufferEvent(
    coreid: UInt,
    index: UInt,
    valid: Bool,
    addr: UInt,
    data: UInt,
    mask: UInt,
    delay: Int = 1,
  ): DiffSbufferEvent = {
    val diff = DifftestModule(new DiffSbufferEvent, delay = delay, dontCare = true)
    diff.coreid := coreid
    diff.index := index
    diff.valid := valid
    diff.addr := u64(addr)
    diff.data := bytesToVec(data, 64)
    diff.mask := fit(mask, diff.mask.getWidth)
    diff
  }

  def atomicEvent(
    coreid: UInt,
    valid: Bool,
    addr: UInt,
    rsData: UInt,
    oldData: UInt,
    cmpData: UInt,
    mask: UInt,
    fuop: UInt,
    highRsData: UInt = 0.U,
    highOldData: UInt = 0.U,
    highCmpData: UInt = 0.U,
    delay: Int = 1,
  ): DiffAtomicEvent = {
    val diff = DifftestModule(new DiffAtomicEvent, delay = delay, dontCare = true)
    diff.coreid := coreid
    diff.valid := valid
    diff.addr := u64(addr)
    diff.data := u64Pair(rsData, highRsData)
    diff.mask := fit(mask, diff.mask.getWidth)
    diff.cmp := u64Pair(cmpData, highCmpData)
    diff.fuop := fit(fuop, diff.fuop.getWidth)
    diff.out := u64Pair(oldData, highOldData)
    diff
  }

  def archIntDelayedUpdate(
    coreid: UInt,
    index: UInt,
    valid: Bool,
    address: UInt,
    data: UInt,
    nack: Bool,
    delay: Int = 1,
  ): DiffArchIntDelayedUpdate = {
    val diff = DifftestModule(new DiffArchIntDelayedUpdate, delay = delay)
    diff.coreid := coreid
    diff.index := index
    diff.valid := valid
    diff.address := address
    diff.data := u64(data)
    diff.nack := nack
    diff
  }

  def archFpDelayedUpdate(
    coreid: UInt,
    index: UInt,
    valid: Bool,
    address: UInt,
    data: UInt,
    nack: Bool,
    delay: Int = 1,
  ): DiffArchFpDelayedUpdate = {
    val diff = DifftestModule(new DiffArchFpDelayedUpdate, delay = delay)
    diff.coreid := coreid
    diff.index := index
    diff.valid := valid
    diff.address := address
    diff.data := u64(data)
    diff.nack := nack
    diff
  }

  def phyIntRegState(
    coreid: UInt,
    value: Vec[UInt],
    numPhyRegs: Int = 32,
  ): DiffPhyIntRegState = {
    val diff = DifftestModule(new DiffPhyIntRegState(numPhyRegs))
    diff.coreid := coreid
    diff.value := value
    diff
  }

  def phyFpRegState(
    coreid: UInt,
    value: Vec[UInt],
    numPhyRegs: Int = 32,
  ): DiffPhyFpRegState = {
    val diff = DifftestModule(new DiffPhyFpRegState(numPhyRegs))
    diff.coreid := coreid
    diff.value := value
    diff
  }

  def archIntRenameTable(
    coreid: UInt,
    value: Vec[UInt],
    numPhyRegs: Int,
  ): DiffArchIntRenameTable = {
    val diff = DifftestModule(new DiffArchIntRenameTable(numPhyRegs))
    diff.coreid := coreid
    diff.value.zip(value).foreach { case (dst, src) => dst := fit(src, dst.getWidth) }
    diff
  }

  def archFpRenameTable(
    coreid: UInt,
    value: Vec[UInt],
    numPhyRegs: Int,
  ): DiffArchFpRenameTable = {
    val diff = DifftestModule(new DiffArchFpRenameTable(numPhyRegs))
    diff.coreid := coreid
    diff.value.zip(value).foreach { case (dst, src) => dst := fit(src, dst.getWidth) }
    diff
  }

  def fpCSRState(
    coreid: UInt,
    fcsr: UInt,
  ): DiffFpCSRState = {
    val diff = DifftestModule(new DiffFpCSRState)
    diff.coreid := coreid
    diff.fcsr := u64(fcsr)
    diff
  }

  def csrState(
    coreid: UInt,
    privilegeMode: UInt,
    mstatus: UInt,
    sstatus: UInt,
    mepc: UInt,
    sepc: UInt,
    mtval: UInt,
    stval: UInt,
    mtvec: UInt,
    stvec: UInt,
    mcause: UInt,
    scause: UInt,
    satp: UInt,
    mip: UInt,
    mie: UInt,
    mscratch: UInt,
    sscratch: UInt,
    mideleg: UInt,
    medeleg: UInt,
  ): DiffCSRState = {
    val diff = DifftestModule(new DiffCSRState)
    diff.coreid := coreid
    diff.privilegeMode := u64(privilegeMode)
    diff.mstatus := u64(mstatus)
    diff.sstatus := u64(sstatus)
    diff.mepc := u64(mepc)
    diff.sepc := u64(sepc)
    diff.mtval := u64(mtval)
    diff.stval := u64(stval)
    diff.mtvec := u64(mtvec)
    diff.stvec := u64(stvec)
    diff.mcause := u64(mcause)
    diff.scause := u64(scause)
    diff.satp := u64(satp)
    diff.mip := u64(mip)
    diff.mie := u64(mie)
    diff.mscratch := u64(mscratch)
    diff.sscratch := u64(sscratch)
    diff.mideleg := u64(mideleg)
    diff.medeleg := u64(medeleg)
    diff
  }
}
