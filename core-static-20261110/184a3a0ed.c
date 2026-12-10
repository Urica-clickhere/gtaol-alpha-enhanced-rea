/* Ghidra pseudocode. CORE10-NEIGHBORS. Source 8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef; entry 184a3a0ed; file offset 22931693. Caller context unknown. */

ulonglong FUN_184a3a0ed(byte *param_1,byte *param_2)

{
  byte bVar1;
  ulonglong uVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  
  bVar4 = 0;
  do {
    bVar3 = *param_1;
    bVar5 = *param_2;
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
    bVar1 = ((byte)(-0x65e940d1 << (bVar4 & 0x1f)) | (byte)(0x9a16bf2f >> 0x20 - (bVar4 & 0x1f))) +
            bVar4;
    bVar4 = bVar4 + 1;
    bVar3 = bVar3 ^ bVar1;
    if ((byte)(bVar3 + 0xbf) < 0x1a) {
      bVar3 = bVar3 + 0x20;
    }
    if ((byte)(bVar5 + 0xbf) < 0x1a) {
      bVar5 = bVar5 + 0x20;
    }
  } while ((bVar3 != 0) && (bVar3 == bVar5));
  if (bVar3 < bVar5) {
    uVar2 = 0xffffffff;
  }
  else {
    uVar2 = (ulonglong)(bVar5 < bVar3);
  }
  return uVar2;
}

