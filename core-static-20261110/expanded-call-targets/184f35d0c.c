/* Ghidra pseudocode. CORE10-CALL-TARGETS. Source 8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef; entry 184f35d0c; file offset 28157196. Caller context unknown. */

/* WARNING: Control flow encountered bad instruction data */

void FUN_184f35d0c(void)

{
  short sVar1;
  uint unaff_EBX;
  longlong unaff_RBP;
  undefined8 unaff_RSI;
  ushort unaff_DI;
  ushort *in_R9;
  undefined1 auStack_f423d [999997];
  
  func_0x000184d7d087();
  *(undefined8 *)((longlong)register0x00000020 + unaff_RBP * 2 + -0x1f7c5caa) = unaff_RSI;
  *(uint *)((longlong)register0x00000020 + unaff_RBP + -0xfbe2e49) =
       *(uint *)((longlong)register0x00000020 + unaff_RBP + -0xfbe2e49) ^ unaff_EBX;
  func_0x000184a5aaa6();
  if (unaff_EBX == 3) {
    func_0x000184cd68cc();
    sVar1 = ((*in_R9 ^ unaff_DI) - 1 ^ 0x9080) + 1;
    func_0x000184c888c4(sVar1 * 2 | (ushort)(sVar1 < 0),0,0xeeb91eec,in_R9 + 1);
    func_0x000184e6dde3(0x994b685a);
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}

