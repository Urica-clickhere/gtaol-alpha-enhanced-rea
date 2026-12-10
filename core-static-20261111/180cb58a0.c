/* Ghidra pseudocode, static decompressed image, unresolved loader transformations. Evidence CORE11-BODY-180cb58a0. */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_180cb58a0(void)

{
  longlong lVar1;
  code *pcVar2;
  longlong lVar3;
  int iVar4;
  undefined8 uVar5;
  ulonglong uVar6;
  undefined8 *puVar7;
  undefined8 *puVar8;
  longlong unaff_GS_OFFSET;
  undefined1 auStackX_10 [8];
  longlong lStackX_18;
  undefined1 *puStack_78;
  undefined8 *puStack_70;
  undefined4 uStack_68;
  undefined4 uStack_64;
  uint uStack_60;
  undefined4 uStack_5c;
  undefined8 uStack_58;
  undefined8 uStack_50;
  longlong lStack_48;
  
  if (cRam0000000182228040 != '\0') {
    uVar6 = (ulonglong)_UNK_1824be9f0;
    lVar1 = *(longlong *)(unaff_GS_OFFSET + 0x58);
    do {
      lVar3 = _UNK_1824a2410;
      if (_UNK_1824a2410 != 0) {
        lStackX_18 = _UNK_1824a2410;
        iVar4 = func_0x000180e1a020(_UNK_1824a2410);
        if (iVar4 != 0) {
          func_0x000180e1a2e4(5);
          pcVar2 = (code *)swi(3);
          (*pcVar2)();
          return;
        }
        if (*(int *)(lVar3 + 0x4c) == 0x7fffffff) {
          *(undefined4 *)(lVar3 + 0x4c) = 0x7ffffffe;
          func_0x000180e1a2e4(6);
          pcVar2 = (code *)swi(3);
          (*pcVar2)();
          return;
        }
        puVar8 = *(undefined8 **)(lVar3 + 0x58);
        for (puVar7 = *(undefined8 **)(lVar3 + 0x50); puVar7 != puVar8; puVar7 = puVar7 + 2) {
          func_0x000180a5da60(*puVar7);
          func_0x000180a3c1d0(*puVar7);
        }
        func_0x000180e1a04c(lVar3);
        func_0x0001809c9b30(_UNK_1824a2410);
      }
      if (*(int *)(*(longlong *)(lVar1 + uVar6 * 8) + 0x208) < _UNK_1824b6514)
      goto code_r0x000180cabac6;
      while( true ) {
        func_0x000180707ae0(auStackX_10);
        uStack_58 = (undefined8 *)0x0;
        uStack_50 = (undefined8 *)0x0;
        lStack_48 = 0;
        lStackX_18 = 0x182244070;
        iVar4 = func_0x000180e1a020(0x182244070);
        if (iVar4 == 0) break;
        func_0x000180e1a2e4(5);
code_r0x000180cabac6:
        func_0x000180e1f740(&UNK_1824b6514);
        if (_UNK_1824b6514 == -1) {
          func_0x000180e1f644(&UNK_180e88ed0);
          func_0x000180e1f6d4(&UNK_1824b6514);
        }
      }
      if (iRam00000001822440bc == 0x7fffffff) {
        iRam00000001822440bc = 0x7ffffffe;
        func_0x000180e1a2e4(6);
        pcVar2 = (code *)swi(3);
        (*pcVar2)();
        return;
      }
      puStack_78 = auStackX_10;
      puStack_70 = &uStack_58;
      func_0x000180cab270(0x1822440c0,&puStack_78);
      func_0x000180e1a04c(0x182244070);
      puVar7 = uStack_50;
      for (puVar8 = uStack_58; puVar8 != puVar7; puVar8 = puVar8 + 3) {
        if (*(int *)(puVar8 + 1) == 1) {
          func_0x000180733890();
        }
        else {
          func_0x000180e1f2e4(*puVar8);
        }
      }
      if (uStack_58 != (undefined8 *)0x0) {
        puVar8 = uStack_58;
        if ((0xfff < (ulonglong)(((lStack_48 - (longlong)uStack_58) / 0x18) * 0x18)) &&
           (puVar8 = (undefined8 *)uStack_58[-1],
           0x1f < (ulonglong)((longlong)uStack_58 + (-8 - (longlong)puVar8)))) {
          func_0x000180e26314(0,0,0,0,0);
          pcVar2 = (code *)swi(3);
          (*pcVar2)();
          return;
        }
        func_0x000180e1f2e4(puVar8);
      }
      uStack_60 = uStack_60 & 0xffffff00;
      uVar5 = func_0x000180700210();
      uStack_58 = (undefined8 *)CONCAT44(uStack_64,uStack_68);
      uStack_50 = (undefined8 *)CONCAT44(uStack_5c,uStack_60);
      func_0x000180707a30(uVar5,&uStack_58);
    } while (cRam0000000182228040 != '\0');
  }
  return;
}

