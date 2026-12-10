/* Analyst parameter labels derived from buffer accesses and output counters.
 * Generated operations and original synthesized FUN_184a38b0c name are preserved.
 * Argument 3/6 meaning and caller contract remain unresolved.
 * Ghidra pseudocode with unresolved types and register values. No claim of source recovery.
 * Evidence CORE9-CURRENT-DECODER / CORE9-CURRENT-DECODER-BODY.
 */
/* Ghidra-generated pseudocode, original symbols unknown. SHA256 8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef; VA 184a38b0c; file offset 22926092; isolated slice size 8192. */

undefined8
FUN_184a38b0c(undefined4 *model_context,byte *input_begin,undefined8 arg3_unresolved,longlong *consumed_input_out,
             longlong output_begin,undefined8 arg6_unresolved,ulonglong *produced_output_out)

{
  undefined1 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined2 *puVar5;
  bool bVar6;
  short sVar7;
  byte bVar8;
  uint uVar9;
  ushort uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  undefined1 *puVar15;
  undefined8 uVar16;
  uint uVar17;
  ulonglong uVar18;
  longlong lVar19;
  ushort *puVar20;
  int iVar21;
  longlong lVar22;
  int iVar23;
  ushort unaff_SI;
  undefined2 *puVar24;
  byte *pbVar25;
  int iVar26;
  ushort *puVar27;
  uint uVar28;
  int iVar29;
  ulonglong in_R11;
  ulonglong uVar30;
  undefined2 *puVar31;
  byte *pbVar32;
  ulonglong uVar33;
  ulonglong uVar34;
  undefined1 uStack0000000000000000;
  uint uStackX_8;
  uint uStack_68;
  uint uStack_64;
  
  puVar5 = *(undefined2 **)(model_context + 4);
  uVar2 = model_context[2];
  uStack_68 = 0;
  uVar14 = 1;
  sVar7 = 0;
  if (unaff_SI != 0) {
    for (; (unaff_SI >> sVar7 & 1) == 0; sVar7 = sVar7 + 1) {
    }
  }
  uVar30 = in_R11 & 0xffffffffffffff00;
  uVar3 = model_context[1];
  uVar4 = *model_context;
  *consumed_input_out = 0;
  *produced_output_out = 0;
  bVar8 = (byte)uVar4;
  uStackX_8 = 1;
  uVar9 = 1;
  uVar11 = (0x300 << (bVar8 + (char)model_context[1] & 0x1f)) + 0x736;
  uStack_64 = 1;
  if (uVar11 != 0) {
    puVar31 = puVar5;
    for (uVar18 = (ulonglong)uVar11; uVar18 != 0; uVar18 = uVar18 - 1) {
      *puVar31 = 0x400;
      puVar31 = puVar31 + 1;
    }
  }
  pbVar32 = input_begin + -1;
  uVar18 = 0;
  uVar11 = 0xffffffff;
  uVar33 = 0;
  pbVar25 = input_begin;
  do {
    if (pbVar25 == pbVar32) {
      return 1;
    }
    uVar17 = (int)uVar33 + 1;
    uVar33 = (ulonglong)uVar17;
    uVar18 = (ulonglong)((int)uVar18 << 8 | (uint)*pbVar25);
    pbVar25 = pbVar25 + 1;
    uVar34 = 0;
  } while ((int)uVar17 < 5);
LAB_184a38d15:
  sVar7 = 0xf;
  if ((ushort)uVar14 != 0) {
    for (; (ushort)((ushort)uVar14 >> sVar7) == 0; sVar7 = sVar7 + -1) {
    }
  }
  uVar17 = (uint)uVar34 & (1 << ((byte)uVar2 & 0x1f)) - 1U;
  lVar22 = (longlong)(int)(uStack_68 << 4) + (longlong)(int)uVar17;
  if (uVar11 < 0x1000000) {
    if (pbVar25 == pbVar32) goto LAB_184a39f18;
    uVar11 = uVar11 << 8;
    uVar18 = (ulonglong)((int)uVar18 << 8 | (uint)*pbVar25);
    pbVar25 = pbVar25 + 1;
  }
  uVar10 = puVar5[lVar22];
  uVar12 = (uVar11 >> 0xb) * (uint)uVar10;
  if ((uint)uVar18 < uVar12) {
    uVar17 = 1;
    puVar5[lVar22] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10;
    lVar22 = ((1 << ((byte)uVar3 & 0x1f)) - 1 & uVar34) << (bVar8 & 0x3f);
    lVar19 = ((uVar30 & 0xff) >> (8 - bVar8 & 0x3f)) + lVar22;
    sVar7 = 0xf;
    uVar10 = (ushort)CONCAT71((int7)((ulonglong)lVar22 >> 8),(byte)lVar22 | (byte)uVar18);
    if (uVar10 != 0) {
      for (; uVar10 >> sVar7 == 0; sVar7 = sVar7 + -1) {
      }
    }
    uVar11 = uVar12;
    if ((int)uStack_68 < 7) goto LAB_184a38f61;
    lVar22 = 0;
    if (&uStack0000000000000000 != (undefined1 *)0x68) {
      for (; ((ulonglong)&uStack_68 >> lVar22 & 1) == 0; lVar22 = lVar22 + 1) {
      }
    }
    uVar12 = (uint)*(byte *)((uVar34 - uVar14) + output_begin);
    rdtsc();
    do {
      uVar12 = uVar12 * 2;
      uVar28 = uVar12 & 0x100;
      lVar22 = (longlong)(int)uVar28 + (longlong)(int)uVar17;
      if (uVar11 < 0x1000000) {
        if (pbVar25 == pbVar32) goto LAB_184a39f18;
        uVar11 = uVar11 << 8;
        uVar18 = (ulonglong)((int)uVar18 << 8 | (uint)*pbVar25);
        pbVar25 = pbVar25 + 1;
      }
      uVar10 = puVar5[lVar19 * 0x300 + lVar22 + 0x836];
      uVar13 = (uVar11 >> 0xb) * (uint)uVar10;
      if ((uint)uVar18 < uVar13) {
        uVar17 = uVar17 * 2;
        puVar5[lVar19 * 0x300 + lVar22 + 0x836] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10
        ;
        uVar11 = uVar13;
        if (uVar28 != 0) goto joined_r0x000184a38f5b;
      }
      else {
        uVar11 = uVar11 - uVar13;
        uVar18 = (ulonglong)((uint)uVar18 - uVar13);
        uVar17 = uVar17 * 2 + 1;
        puVar5[lVar19 * 0x300 + lVar22 + 0x836] = uVar10 - (uVar10 >> 5);
        if (uVar28 == 0) goto joined_r0x000184a38f5b;
      }
    } while ((int)uVar17 < 0x100);
    goto LAB_184a3908d;
  }
  uVar11 = uVar11 - uVar12;
  uVar12 = (uint)uVar18 - uVar12;
  lVar19 = 0x3f;
  if (uVar17 != 0) {
    for (; uVar17 >> lVar19 == 0; lVar19 = lVar19 + -1) {
    }
  }
  puVar5[lVar22] = uVar10 - (uVar10 >> 5);
  if (uVar11 < 0x1000000) {
    if (pbVar25 == pbVar32) goto LAB_184a39f18;
    uVar11 = uVar11 * 0x100;
    uVar12 = uVar12 * 0x100 | (uint)*pbVar25;
    pbVar25 = pbVar25 + 1;
  }
  uVar10 = puVar5[(longlong)(int)uStack_68 + 0xc0];
  uVar28 = (uVar11 >> 0xb) * (uint)uVar10;
  uVar13 = uVar14;
  if (uVar12 < uVar28) {
    puVar5[(longlong)(int)uStack_68 + 0xc0] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10;
    puVar20 = puVar5 + 0x332;
    bVar6 = (int)uStack_68 < 7;
    uStack_68 = 3;
    if (bVar6) {
      uStack_68 = 0;
    }
    uStack_64 = uVar9;
    uVar9 = uStackX_8;
LAB_184a396ac:
    uStackX_8 = uVar14;
    if (uVar28 < 0x1000000) {
      if (pbVar25 == pbVar32) goto LAB_184a39f18;
      uVar28 = uVar28 << 8;
      uVar12 = uVar12 << 8 | (uint)*pbVar25;
      pbVar25 = pbVar25 + 1;
    }
    uVar18 = (ulonglong)uVar12;
    uVar10 = *puVar20;
    sVar7 = 0xf;
    if ((ushort)puVar5 != 0) {
      for (; (ushort)((ushort)puVar5 >> sVar7) == 0; sVar7 = sVar7 + -1) {
      }
    }
    uVar11 = (uVar28 >> 0xb) * (uint)uVar10;
    if (uVar12 < uVar11) {
      iVar26 = 0;
      *puVar20 = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10;
      iVar21 = 3;
      puVar27 = puVar20 + (longlong)(int)(uVar17 * 8) + 2;
    }
    else {
      uVar28 = uVar28 - uVar11;
      uVar12 = uVar12 - uVar11;
      *puVar20 = uVar10 - (uVar10 >> 5);
      if (uVar28 < 0x1000000) {
        if (pbVar25 == pbVar32) goto LAB_184a39f18;
        uVar28 = uVar28 * 0x100;
        uVar12 = uVar12 * 0x100 | (uint)*pbVar25;
        pbVar25 = pbVar25 + 1;
      }
      uVar18 = (ulonglong)uVar12;
      uVar10 = puVar20[1];
      uVar14 = (uVar28 >> 0xb) * (uint)uVar10;
      if (uVar12 < uVar14) {
        sVar7 = 0;
        if ((ushort)pbVar32 != 0) {
          for (; ((ushort)pbVar32 >> sVar7 & 1) == 0; sVar7 = sVar7 + 1) {
          }
        }
        iVar26 = 8;
        puVar20[1] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10;
        iVar21 = 3;
        puVar27 = puVar20 + (longlong)(int)(uVar17 * 8) + 0x82;
        uVar11 = uVar14;
      }
      else {
        uVar11 = uVar28 - uVar14;
        uVar18 = (ulonglong)(uVar12 - uVar14);
        puVar27 = puVar20 + 0x102;
        iVar26 = 0x10;
        iVar21 = 8;
        puVar20[1] = uVar10 - (uVar10 >> 5);
      }
    }
    iVar23 = 1;
    iVar29 = iVar21;
    do {
      if (uVar11 < 0x1000000) {
        if (pbVar25 == pbVar32) goto LAB_184a39f18;
        lVar22 = 0;
        if (uVar34 != 0) {
          for (; (uVar34 >> lVar22 & 1) == 0; lVar22 = lVar22 + 1) {
          }
        }
        uVar11 = uVar11 << 8;
        uVar18 = (ulonglong)((int)uVar18 << 8 | (uint)*pbVar25);
        pbVar25 = pbVar25 + 1;
      }
      uVar10 = puVar27[iVar23];
      uVar14 = (uVar11 >> 0xb) * (uint)uVar10;
      if ((uint)uVar18 < uVar14) {
        sVar7 = 0;
        if ((ushort)iVar29 != 0) {
          for (; ((ushort)iVar29 >> sVar7 & 1) == 0; sVar7 = sVar7 + 1) {
          }
        }
        puVar27[iVar23] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10;
        uVar11 = uVar14;
        iVar23 = iVar23 * 2;
      }
      else {
        uVar11 = uVar11 - uVar14;
        uVar18 = (ulonglong)((uint)uVar18 - uVar14);
        puVar27[iVar23] = uVar10 - (uVar10 >> 5);
        iVar23 = iVar23 * 2 + 1;
      }
      iVar29 = iVar29 + -1;
    } while (iVar29 != 0);
    sVar7 = 0;
    if ((ushort)iVar21 != 0) {
      for (; ((ushort)iVar21 >> sVar7 & 1) == 0; sVar7 = sVar7 + 1) {
      }
    }
    uVar14 = iVar23 + (iVar26 - (1 << (sbyte)iVar21));
    puVar31 = (undefined2 *)0x0;
    if (uStack_68 < 4) {
      uStack_68 = uStack_68 + 7;
      iVar21 = 6;
      iVar26 = 1;
      uVar17 = 3;
      if ((int)uVar14 < 4) {
        uVar17 = uVar14;
      }
      puVar31 = puVar5 + (longlong)(int)(uVar17 << 6) + 0x1b0;
      do {
        if (uVar11 < 0x1000000) {
          if (pbVar25 == pbVar32) goto LAB_184a39f18;
          uVar11 = uVar11 << 8;
          uVar18 = (ulonglong)((int)uVar18 << 8 | (uint)*pbVar25);
          pbVar25 = pbVar25 + 1;
        }
        uVar10 = puVar31[iVar26];
        uVar17 = (uVar11 >> 0xb) * (uint)uVar10;
        if ((uint)uVar18 < uVar17) {
          puVar31[iVar26] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10;
          uVar11 = uVar17;
          iVar26 = iVar26 * 2;
        }
        else {
          uVar11 = uVar11 - uVar17;
          uVar18 = (ulonglong)((uint)uVar18 - uVar17);
          puVar31[iVar26] = uVar10 - (uVar10 >> 5);
          iVar26 = iVar26 * 2 + 1;
        }
        iVar21 = iVar21 + -1;
      } while (iVar21 != 0);
      uVar13 = iVar26 - 0x40;
      if (3 < (int)uVar13) {
        iVar26 = ((int)uVar13 >> 1) + -1;
        uVar17 = uVar13 & 1 | 2;
        if ((int)uVar13 < 0xe) {
          lVar22 = (longlong)(int)uVar13;
          uVar13 = uVar17 << ((byte)iVar26 & 0x1f);
          puVar24 = puVar5 + ((ulonglong)uVar13 - lVar22) + 0x2af;
        }
        else {
          iVar26 = ((int)uVar13 >> 1) + -5;
          do {
            if (uVar11 < 0x1000000) {
              if (pbVar25 == pbVar32) goto LAB_184a39f18;
              uVar11 = uVar11 << 8;
              uVar18 = (ulonglong)((int)uVar18 << 8 | (uint)*pbVar25);
              pbVar25 = pbVar25 + 1;
            }
            uVar11 = uVar11 >> 1;
            uVar17 = uVar17 * 2;
            if (uVar11 <= (uint)uVar18) {
              uVar18 = (ulonglong)((uint)uVar18 - uVar11);
              uVar17 = uVar17 | 1;
            }
            iVar26 = iVar26 + -1;
          } while (iVar26 != 0);
          puVar24 = puVar5 + 0x322;
          uVar13 = uVar17 << 4;
          iVar26 = 4;
        }
        uVar17 = 1;
        iVar21 = 1;
        do {
          puVar31 = (undefined2 *)(longlong)iVar21;
          if (uVar11 < 0x1000000) {
            if (pbVar25 == pbVar32) goto LAB_184a39f18;
            uVar11 = uVar11 << 8;
            uVar18 = (ulonglong)((int)uVar18 << 8 | (uint)*pbVar25);
            pbVar25 = pbVar25 + 1;
            lVar22 = 0x3f;
            if (uVar14 != 0) {
              for (; uVar14 >> lVar22 == 0; lVar22 = lVar22 + -1) {
              }
            }
          }
          uVar10 = puVar24[(longlong)puVar31];
          uVar12 = (uVar11 >> 0xb) * (uint)uVar10;
          if ((uint)uVar18 < uVar12) {
            iVar21 = iVar21 * 2;
            puVar24[(longlong)puVar31] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10;
            uVar11 = uVar12;
          }
          else {
            uVar11 = uVar11 - uVar12;
            uVar18 = (ulonglong)((uint)uVar18 - uVar12);
            iVar21 = iVar21 * 2 + 1;
            uVar13 = uVar13 | uVar17;
            puVar24[(longlong)puVar31] = uVar10 - (uVar10 >> 5);
          }
          uVar17 = uVar17 * 2;
          iVar26 = iVar26 + -1;
        } while (iVar26 != 0);
      }
      uVar13 = uVar13 + 1;
      uVar33 = uVar34;
      if (uVar13 == 0) goto LAB_184a39e33;
    }
    iVar26 = uVar14 + 2;
    if (uVar13 <= uVar34) {
      uVar30 = (ulonglong)puVar31 & 0xffffffffffffff00;
      puVar15 = (undefined1 *)((uVar34 - (longlong)(int)uVar13) + output_begin);
      while( true ) {
        uVar1 = *puVar15;
        uVar30 = CONCAT71((int7)(uVar30 >> 8),uVar1);
        uVar33 = uVar34 + 1;
        puVar15 = puVar15 + 1;
        iVar26 = iVar26 + -1;
        *(undefined1 *)(uVar34 + output_begin) = uVar1;
        if (iVar26 == 0) break;
        uVar34 = uVar33;
        if (uVar33 == 0xffffffffffffffff) goto LAB_184a39e33;
      }
      uVar14 = uVar13;
      goto LAB_184a39ef5;
    }
    goto LAB_184a39f18;
  }
  uVar11 = uVar11 - uVar28;
  uVar12 = uVar12 - uVar28;
  puVar5[(longlong)(int)uStack_68 + 0xc0] = uVar10 - (uVar10 >> 5);
  if (uVar11 < 0x1000000) {
    if (pbVar25 == pbVar32) goto LAB_184a39f18;
    uVar11 = uVar11 * 0x100;
    uVar12 = uVar12 * 0x100 | (uint)*pbVar25;
    pbVar25 = pbVar25 + 1;
  }
  uVar10 = puVar5[(longlong)(int)uStack_68 + 0xcc];
  uVar28 = (uVar11 >> 0xb) * (uint)uVar10;
  if (uVar28 <= uVar12) {
    uVar11 = uVar11 - uVar28;
    uVar12 = uVar12 - uVar28;
    puVar5[(longlong)(int)uStack_68 + 0xcc] = uVar10 - (uVar10 >> 5);
    if (uVar11 < 0x1000000) {
      if (pbVar25 == pbVar32) goto LAB_184a39f18;
      uVar11 = uVar11 * 0x100;
      uVar12 = uVar12 * 0x100 | (uint)*pbVar25;
      pbVar25 = pbVar25 + 1;
    }
    uVar10 = puVar5[(longlong)(int)uStack_68 + 0xd8];
    uVar28 = (uVar11 >> 0xb) * (uint)uVar10;
    if (uVar12 < uVar28) {
      puVar5[(longlong)(int)uStack_68 + 0xd8] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10;
      uVar13 = uStackX_8;
    }
    else {
      uVar11 = uVar11 - uVar28;
      uVar12 = uVar12 - uVar28;
      puVar5[(longlong)(int)uStack_68 + 0xd8] = uVar10 - (uVar10 >> 5);
      if (uVar11 < 0x1000000) {
        if (pbVar25 == pbVar32) goto LAB_184a39f18;
        uVar11 = uVar11 * 0x100;
        sVar7 = 0;
        if ((ushort)lVar22 != 0) {
          for (; ((ushort)lVar22 >> sVar7 & 1) == 0; sVar7 = sVar7 + 1) {
          }
        }
        uVar12 = uVar12 * 0x100 | (uint)*pbVar25;
        pbVar25 = pbVar25 + 1;
      }
      uVar10 = puVar5[(longlong)(int)uStack_68 + 0xe4];
      uVar13 = (uVar11 >> 0xb) * (uint)uVar10;
      if (uVar12 < uVar13) {
        puVar5[(longlong)(int)uStack_68 + 0xe4] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10
        ;
        uVar28 = uVar13;
        uVar13 = uVar9;
      }
      else {
        uVar28 = uVar11 - uVar13;
        uVar12 = uVar12 - uVar13;
        puVar5[(longlong)(int)uStack_68 + 0xe4] = uVar10 - (uVar10 >> 5);
        sVar7 = 0xf;
        if ((ushort)uStack_64 != 0) {
          for (; (ushort)((ushort)uStack_64 >> sVar7) == 0; sVar7 = sVar7 + -1) {
          }
        }
        uVar13 = uStack_64;
        uStack_64 = uVar9;
      }
      uVar9 = uStackX_8;
    }
    uStackX_8 = uVar14;
LAB_184a39684:
    bVar6 = (int)uStack_68 < 7;
    uStack_68 = 0xb;
    if (bVar6) {
      uStack_68 = 8;
    }
    puVar20 = puVar5 + 0x534;
    uVar14 = uStackX_8;
    goto LAB_184a396ac;
  }
  sVar7 = 0;
  if ((ushort)uVar30 != 0) {
    for (; ((ushort)uVar30 >> sVar7 & 1) == 0; sVar7 = sVar7 + 1) {
    }
  }
  puVar5[(longlong)(int)uStack_68 + 0xcc] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10;
  if (uVar28 < 0x1000000) {
    if (pbVar25 == pbVar32) goto LAB_184a39f18;
    uVar28 = uVar28 * 0x100;
    uVar12 = uVar12 << 8 | (uint)*pbVar25;
    pbVar25 = pbVar25 + 1;
  }
  uVar18 = (ulonglong)uVar12;
  uVar10 = puVar5[lVar22 + 0xf0];
  uVar11 = (uVar28 >> 0xb) * (uint)uVar10;
  if (uVar11 <= uVar12) {
    uVar28 = uVar28 - uVar11;
    uVar12 = uVar12 - uVar11;
    puVar5[lVar22 + 0xf0] = uVar10 - (uVar10 >> 5);
    goto LAB_184a39684;
  }
  puVar5[lVar22 + 0xf0] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10;
  if (uVar34 == 0) goto LAB_184a39f18;
  bVar6 = (int)uStack_68 < 7;
  uStack_68 = 0xb;
  if (bVar6) {
    uStack_68 = 9;
  }
  uVar33 = uVar34 + 1;
  uVar1 = *(undefined1 *)((uVar34 - uVar14) + output_begin);
  uVar30 = CONCAT71((int7)(uVar30 >> 8),uVar1);
  *(undefined1 *)(uVar34 + output_begin) = uVar1;
LAB_184a39ef5:
  uVar34 = uVar33;
  if (uVar33 == 0xffffffffffffffff) goto LAB_184a39e33;
  goto LAB_184a38d15;
joined_r0x000184a38f5b:
  if ((int)uVar17 < 0x100) {
LAB_184a38f61:
    lVar22 = (longlong)(int)uVar17;
    if (uVar11 < 0x1000000) {
      if (pbVar25 == pbVar32) goto LAB_184a39f18;
      uVar11 = uVar11 << 8;
      uVar18 = (ulonglong)((int)uVar18 << 8 | (uint)*pbVar25);
      pbVar25 = pbVar25 + 1;
    }
    uVar10 = puVar5[lVar19 * 0x300 + lVar22 + 0x736];
    uVar12 = (uVar11 >> 0xb) * (uint)uVar10;
    if ((uint)uVar18 < uVar12) {
      uVar17 = uVar17 * 2;
      puVar5[lVar19 * 0x300 + lVar22 + 0x736] = (short)((int)(0x800 - (uint)uVar10) >> 5) + uVar10;
      uVar11 = uVar12;
    }
    else {
      uVar11 = uVar11 - uVar12;
      uVar18 = (ulonglong)((uint)uVar18 - uVar12);
      uVar17 = uVar17 * 2 + 1;
      puVar5[lVar19 * 0x300 + lVar22 + 0x736] = uVar10 - (uVar10 >> 5);
    }
    goto joined_r0x000184a38f5b;
  }
LAB_184a3908d:
  uVar33 = uVar34 + 1;
  *(char *)(uVar34 + output_begin) = (char)uVar17;
  uVar30 = (ulonglong)(uVar17 & 0xff);
  if ((int)uStack_68 < 4) {
    uStack_68 = 0;
  }
  else if ((int)uStack_68 < 10) {
    uStack_68 = uStack_68 - 3;
  }
  else {
    uStack_68 = uStack_68 - 6;
  }
  goto LAB_184a39ef5;
LAB_184a39e33:
  if (uVar11 < 0x1000000) {
    if (pbVar25 == pbVar32) {
LAB_184a39f18:
      uVar16 = 1;
      goto LAB_184a39e99;
    }
    pbVar25 = pbVar25 + 1;
  }
  *consumed_input_out = (longlong)pbVar25 - (longlong)input_begin;
  pbVar32 = (byte *)(uVar18 ^ 0x400);
  *produced_output_out = uVar33;
  uVar16 = 0;
LAB_184a39e99:
  sVar7 = 0xf;
  if ((ushort)pbVar32 != 0) {
    for (; (ushort)((ushort)pbVar32 >> sVar7) == 0; sVar7 = sVar7 + -1) {
    }
  }
  return uVar16;
}

