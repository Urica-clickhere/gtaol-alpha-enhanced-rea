/* Analyst export of Ghidra pseudocode; not original source. Evidence SERVER18-GHIDRA-18032adf0 */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_18032adf0(undefined8 param_1)

{
  ulonglong uVar1;
  longlong lVar2;
  int iVar3;
  byte bVar4;
  longlong lStack_18;
  short sStack_a;
  
  uVar1 = func_0x000182d5e3fa(param_1);
  uVar1 = uVar1 & 0xffffffffffffff30;
  if (lStack_18 != 0) {
    bVar4 = 0;
    if (**(longlong **)(lStack_18 + 0x18) != 0) {
      iVar3 = *(int *)**(undefined8 **)(lStack_18 + 0x18);
      lVar2 = func_0x000182976271();
      *(int *)(lVar2 + -0x77) = (*(int *)(lVar2 + -0x77) - iVar3) - (uint)bVar4;
    }
    uVar1 = func_0x000182dd6432(0);
    _DAT_1824bd79c = (undefined4)uVar1;
    sStack_a = (short)((ulonglong)param_1 >> 0x30);
    if (sStack_a != 0) {
      uVar1 = func_0x000182976317(sStack_a);
      _DAT_1824bd79a = (undefined2)uVar1;
    }
  }
  return uVar1;
}

