/* Ghidra pseudocode, static decompressed image, unresolved loader transformations. Evidence CORE11-BODY-180cab3f0. */

undefined8 * FUN_180cab3f0(undefined8 *param_1)

{
  longlong lVar1;
  undefined8 uVar2;
  undefined *apuStack_50 [7];
  undefined **ppuStack_18;
  
  uVar2 = 0;
  lVar1 = func_0x000180e1f65c(0x68);
  if (lVar1 != 0) {
    apuStack_50[0] = &UNK_18208ac98;
    ppuStack_18 = apuStack_50;
    uVar2 = func_0x0001807075d0(lVar1,apuStack_50);
  }
  *param_1 = uVar2;
  return param_1;
}

