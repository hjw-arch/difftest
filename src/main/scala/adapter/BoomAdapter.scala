package difftest.adapter

import chisel3._
import difftest._

object BoomAdapter {
  private def fit(x: UInt, width: Int): UInt =
    if (x.getWidth > width) x(width - 1, 0) else x.pad(width)

  def mirrorPhysicalRegFile(
    numRegs: Int,
    width: Int,
    writes: Seq[(Bool, UInt, UInt)],
    skipZero: Boolean = false,
  ): Vec[UInt] = {
    val state = RegInit(VecInit(Seq.fill(numRegs)(0.U(width.W))))
    for ((valid, addr, data) <- writes) {
      val doWrite = if (skipZero) valid && addr =/= 0.U else valid
      when(doWrite) {
        state(addr) := fit(data, width)
      }
    }
    state
  }

  def physicalIntAndRenameTable(
    coreid: UInt,
    physRegs: Vec[UInt],
    committedMap: Vec[UInt],
    numPhyRegs: Int,
  ): Unit = {
    RiscVAdapter.phyIntRegState(coreid, physRegs, numPhyRegs)
    RiscVAdapter.archIntRenameTable(coreid, committedMap, numPhyRegs)
  }

  def physicalFpAndRenameTable(
    coreid: UInt,
    physRegs: Vec[UInt],
    committedMap: Vec[UInt],
    numPhyRegs: Int,
  ): Unit = {
    RiscVAdapter.phyFpRegState(coreid, physRegs, numPhyRegs)
    RiscVAdapter.archFpRenameTable(coreid, committedMap, numPhyRegs)
  }

  def instrCommit(
    coreid: UInt,
    index: UInt,
    valid: Bool,
    pc: UInt,
    instr: UInt,
    isRVC: Bool,
    dstRtype: UInt,
    fixRtype: UInt,
    fpRtype: UInt,
    logicalDest: UInt,
    physicalDest: UInt,
    destValid: Bool,
    numPhyRegs: Int,
    robIdx: UInt = 0.U,
    lqIdx: UInt = 0.U,
    sqIdx: UInt = 0.U,
    isLoad: Bool = false.B,
    isStore: Bool = false.B,
    skip: Bool = false.B,
    delayedWb: Bool = false.B,
    isExit: Bool = false.B,
    delay: Int = 1,
  ): DiffInstrCommit = {
    RiscVAdapter.instrCommit(
      coreid = coreid,
      index = index,
      valid = valid,
      pc = pc,
      instr = instr,
      skip = skip,
      isRVC = isRVC,
      rfwen = destValid && dstRtype === fixRtype && logicalDest =/= 0.U,
      fpwen = destValid && dstRtype === fpRtype,
      wpdest = physicalDest,
      wdest = logicalDest,
      delayedWb = delayedWb,
      isExit = isExit,
      robIdx = robIdx,
      lqIdx = lqIdx,
      sqIdx = sqIdx,
      isLoad = isLoad,
      isStore = isStore,
      numPhyRegs = numPhyRegs,
      delay = delay,
    )
  }

  def loadEvent(
    coreid: UInt,
    index: UInt,
    valid: Bool,
    paddr: UInt,
    opType: UInt,
    isAtomic: Bool,
    isLoad: Bool,
    delay: Int = 1,
  ): DiffLoadEvent = {
    RiscVAdapter.loadEvent(
      coreid = coreid,
      index = index,
      valid = valid,
      paddr = paddr,
      opType = opType,
      isAtomic = isAtomic,
      isLoad = isLoad,
      delay = delay,
    )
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
    delay: Int = 1,
  ): DiffStoreEvent = {
    RiscVAdapter.storeEvent(
      coreid = coreid,
      index = index,
      valid = valid,
      addr = addr,
      data = data,
      mask = mask,
      pc = pc,
      robIdx = robIdx,
      delay = delay,
    )
  }
}
