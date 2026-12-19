/* FUNCTION ram:00020768 FUN_ram_00020768 */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 FUN_ram_00020768(int param_1)

{
  int iVar1;
  undefined4 uVar2;
  
  _DAT_ram_40018024 = 0x40000;
  iVar1 = 500000000;
  do {
    if ((_DAT_ram_40018034 & 0x45) != 0) {
      _DAT_ram_40018024 = 0xf0000000;
      iVar1 = FUN_ram_000306b0(4);
      if (iVar1 == 0) {
        iVar1 = FUN_ram_000306b0(1);
        if (iVar1 == 0) {
          iVar1 = FUN_ram_00030654();
          uVar2 = 0x10;
          if (param_1 == iVar1) {
            FUN_ram_000306be(0x7ff);
            uVar2 = 0;
          }
        }
        else {
          FUN_ram_000306be(0x7ff);
          uVar2 = 1;
        }
      }
      else {
        FUN_ram_000306be(0x7ff);
        uVar2 = 3;
      }
      return uVar2;
    }
    iVar1 = iVar1 + -1;
  } while (iVar1 != 0);
  return 0x2b;
}



/* FUNCTION ram:000207ec FUN_ram_000207ec */

void FUN_ram_000207ec(undefined4 param_1)

{
  *(undefined4 *)(gp + -0x504) = 7;
  *(undefined4 *)(gp + -0x508) = param_1;
  *(undefined4 *)(gp + -0x500) = 0x40;
  *(undefined4 *)(gp + -0x4fc) = 0;
  *(undefined4 *)(gp + -0x4f8) = 0x400;
  FUN_ram_00030632(gp + -0x508);
  FUN_ram_00020768(7);
  return;
}
/* FUNCTION ram:00021026 FUN_ram_00021026 */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 FUN_ram_00021026(byte *param_1)

{
  int iVar1;
  undefined4 uVar2;
  
  *(int *)(gp + -0x508) = *(int *)(gp + -0x7fc) << 0x10;
  *(undefined4 *)(gp + -0x504) = 0xd;
  *(undefined4 *)(gp + -0x500) = 0x40;
  *(undefined4 *)(gp + -0x4f8) = 0x400;
  *(undefined4 *)(gp + -0x4fc) = 0;
  FUN_ram_00030632(gp + -0x508);
  do {
  } while ((_DAT_ram_40018034 & 0x45) == 0);
  iVar1 = FUN_ram_000306b0(1);
  if (iVar1 == 0) {
    iVar1 = FUN_ram_000306b0(4);
    if (iVar1 == 0) {
      uVar2 = 0x10;
      if (_DAT_ram_40018010 == 0xd) {
        FUN_ram_000306be(0x7ff);
        uVar2 = 0;
        *param_1 = (byte)(_DAT_ram_40018014 >> 9) & 0xf;
      }
    }
    else {
      FUN_ram_000306be(4);
      uVar2 = 3;
    }
  }
  else {
    FUN_ram_000306be(1);
    uVar2 = 1;
  }
  return uVar2;
}
