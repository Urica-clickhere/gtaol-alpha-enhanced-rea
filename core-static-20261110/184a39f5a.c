/* Ghidra pseudocode. CORE10-NEIGHBORS. Source 8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef; entry 184a39f5a; file offset 22931290. Caller context unknown. */

undefined8 FUN_184a39f5a(longlong param_1,ulonglong param_2,uint param_3,longlong param_4)

{
  uint *puVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar3 = 0;
  if (param_2 != 0) {
    do {
      puVar1 = (uint *)(uVar3 + param_1);
      uVar2 = (5 - param_1) + (longlong)puVar1;
      if (((((uVar2 + 4 < param_2) && ((*puVar1 ^ param_3) == *(uint *)(param_4 + 0x1c))) &&
           ((*(uint *)(uVar3 + 4 + param_1) ^ param_3) == *(uint *)(param_4 + 0x20))) &&
          ((*(ushort *)(uVar3 + 8 + param_1) ^ param_3) == *(uint *)(param_4 + 0x24))) ||
         ((((uVar2 < param_2 && ((*puVar1 ^ param_3) == *(uint *)(param_4 + 0x28))) &&
           ((*(ushort *)(uVar3 + 4 + param_1) ^ param_3) == *(uint *)(param_4 + 0x2c))) ||
          (((uVar2 + 3 < param_2 && ((*puVar1 ^ param_3) == *(uint *)(param_4 + 0x30))) &&
           (((*(uint *)(uVar3 + 4 + param_1) ^ param_3) == *(uint *)(param_4 + 0x34) &&
            ((*(byte *)(uVar3 + 8 + param_1) ^ param_3) == *(uint *)(param_4 + 0x38))))))))) {
        return 1;
      }
      uVar3 = uVar3 + 1;
    } while (uVar3 < param_2);
  }
  return 0;
}

