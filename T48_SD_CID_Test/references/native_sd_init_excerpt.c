/* FUNCTION ram:000209a6 FUN_ram_000209a6 */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int FUN_ram_000209a6(void)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  char cVar4;
  undefined1 *puVar5;
  
  _DAT_ram_40021004 = _DAT_ram_40021004 | 0x80;
  *(undefined4 *)(gp + -0x288) = 0;
  *(undefined1 *)(gp + -0x274) = 0x94;
  *(undefined4 *)(gp + -0x284) = 0;
  *(undefined4 *)(gp + -0x280) = 0;
  *(undefined4 *)(gp + -0x27c) = 0;
  *(undefined4 *)(gp + -0x278) = 0;
  FUN_ram_000305d4(gp + -0x288);
  FUN_ram_00030616(3);
  FUN_ram_00030600(1);
  cVar4 = 'J';
  while( true ) {
    *(undefined4 *)(gp + -0x508) = 0;
    *(undefined4 *)(gp + -0x504) = 0;
    *(undefined4 *)(gp + -0x500) = 0;
    *(undefined4 *)(gp + -0x4fc) = 0;
    *(undefined4 *)(gp + -0x4f8) = 0x400;
    FUN_ram_00030632(gp + -0x508);
    iVar2 = FUN_ram_000206da();
    if (iVar2 == 0) break;
    cVar4 = cVar4 + -1;
    if (cVar4 == '\0') {
      *(uint *)(gp + -0x550) = _DAT_ram_40018014;
      return iVar2;
    }
  }
  *(undefined4 *)(gp + -0x504) = 8;
  *(undefined4 *)(gp + -0x500) = 0x40;
  *(undefined4 *)(gp + -0x508) = 0x1aa;
  *(undefined4 *)(gp + -0x4f8) = 0x400;
  *(undefined4 *)(gp + -0x4fc) = 0;
  FUN_ram_00030632(gp + -0x508);
  iVar2 = FUN_ram_0002071a();
  puVar5 = (undefined1 *)(gp + -0x7ad);
  if ((iVar2 == 0) && ((_DAT_ram_40018014 & 0xfff) == 0x1aa)) {
    *puVar5 = 1;
    iVar2 = 0;
    do {
      *(undefined4 *)(gp + -0x508) = 0;
      *(undefined4 *)(gp + -0x504) = 0x37;
      *(undefined4 *)(gp + -0x500) = 0x40;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar3 = FUN_ram_00020768(0x37);
      if (iVar3 != 0) {
LAB_ram_00020af0:
        *(uint *)(gp + -0x550) = _DAT_ram_40018014;
        return iVar3;
      }
      *(undefined4 *)(gp + -0x508) = 0xc0100000;
      *(undefined4 *)(gp + -0x504) = 0x29;
      *(undefined4 *)(gp + -0x500) = 0x40;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar3 = FUN_ram_00020960();
      uVar1 = _DAT_ram_40018014;
      if (iVar3 != 0) goto LAB_ram_00020af0;
      iVar2 = iVar2 + 1;
      *(uint *)(gp + -0x550) = _DAT_ram_40018014;
      if ((int)uVar1 < 0) {
        if (iVar2 == 50000) {
          return 0x1b;
        }
        if ((int)(uVar1 << 1) < 0) {
          *puVar5 = 2;
        }
LAB_ram_00020b44:
        *(uint *)(gp + -0x550) = _DAT_ram_40018014;
        return 0;
      }
    } while (iVar2 != 50000);
  }
  else {
    *puVar5 = 0;
    iVar2 = 0;
    do {
      *(undefined4 *)(gp + -0x508) = 0;
      *(undefined4 *)(gp + -0x504) = 0x37;
      *(undefined4 *)(gp + -0x500) = 0x40;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar3 = FUN_ram_00020768(0x37);
      if (iVar3 != 0) goto LAB_ram_00020af0;
      *(undefined4 *)(gp + -0x508) = 0xff8000;
      *(undefined4 *)(gp + -0x504) = 0x29;
      *(undefined4 *)(gp + -0x500) = 0x40;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar3 = FUN_ram_00020960();
      uVar1 = _DAT_ram_40018014;
      if (iVar3 != 0) goto LAB_ram_00020af0;
      iVar2 = iVar2 + 1;
      *(uint *)(gp + -0x550) = _DAT_ram_40018014;
      if ((int)uVar1 < 0) {
        if (iVar2 == 50000) {
          return 0x1b;
        }
        goto LAB_ram_00020b44;
      }
    } while (iVar2 != 50000);
  }
  return 0x1b;
}



/* FUNCTION ram:00020bd2 FUN_ram_00020bd2 */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int FUN_ram_00020bd2(void)

{
  int iVar1;
  int iVar2;
  undefined1 uVar3;
  char cVar4;
  int iVar5;
  uint uVar6;
  
  _DAT_ram_40021004 = _DAT_ram_40021004 | 0x80;
  *(undefined4 *)(gp + -0x288) = 0;
  *(undefined1 *)(gp + -0x274) = 0x94;
  *(undefined4 *)(gp + -0x284) = 0;
  *(undefined4 *)(gp + -0x280) = 0;
  *(undefined4 *)(gp + -0x27c) = 0;
  *(undefined4 *)(gp + -0x278) = 0;
  FUN_ram_000305d4(gp + -0x288);
  FUN_ram_00030616(3);
  FUN_ram_00030600(1);
  cVar4 = 'J';
  while( true ) {
    *(undefined4 *)(gp + -0x508) = 0;
    *(undefined4 *)(gp + -0x504) = 0;
    *(undefined4 *)(gp + -0x500) = 0;
    *(undefined4 *)(gp + -0x4fc) = 0;
    *(undefined4 *)(gp + -0x4f8) = 0x400;
    FUN_ram_00030632(gp + -0x508);
    iVar1 = FUN_ram_000206da();
    if (iVar1 == 0) break;
    cVar4 = cVar4 + -1;
    if (cVar4 == '\0') {
      *(int *)(gp + -0x550) = _DAT_ram_40018014;
      return iVar1;
    }
  }
  *(undefined4 *)(gp + -0x508) = 0x1aa;
  *(undefined4 *)(gp + -0x504) = 8;
  *(undefined4 *)(gp + -0x500) = 0x40;
  *(undefined4 *)(gp + -0x4f8) = 0x400;
  *(undefined4 *)(gp + -0x4fc) = 0;
  FUN_ram_00030632(gp + -0x508);
  iVar1 = FUN_ram_0002071a();
  uVar6 = 0;
  if (iVar1 == 0) {
    *(undefined1 *)(gp + -0x7ad) = 1;
    uVar6 = 0x40000000;
  }
  *(undefined4 *)(gp + -0x504) = 0x37;
  *(undefined4 *)(gp + -0x500) = 0x40;
  *(undefined4 *)(gp + -0x4f8) = 0x400;
  *(undefined4 *)(gp + -0x508) = 0;
  *(undefined4 *)(gp + -0x4fc) = 0;
  FUN_ram_00030632(gp + -0x508);
  iVar1 = FUN_ram_00020768(0x37);
  iVar5 = 0;
  if (iVar1 == 0) {
    do {
      *(undefined4 *)(gp + -0x508) = 0;
      *(undefined4 *)(gp + -0x504) = 0x37;
      *(undefined4 *)(gp + -0x500) = 0x40;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar2 = FUN_ram_00020768(0x37);
      if (iVar2 != 0) {
LAB_ram_00020d3a:
        *(int *)(gp + -0x550) = _DAT_ram_40018014;
        return iVar2;
      }
      *(uint *)(gp + -0x508) = uVar6 | 0x80100000;
      *(undefined4 *)(gp + -0x504) = 0x29;
      *(undefined4 *)(gp + -0x500) = 0x40;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar2 = FUN_ram_00020960();
      iVar1 = _DAT_ram_40018014;
      *(int *)(gp + -0x550) = _DAT_ram_40018014;
      if (iVar2 != 0) {
        return iVar2;
      }
      iVar5 = iVar5 + 1;
      if (iVar1 < 0) {
        if (iVar5 == 50000) {
          return 0x1b;
        }
        if (iVar1 << 1 < 0) {
          uVar3 = 2;
LAB_ram_00020d8e:
          *(undefined1 *)(gp + -0x7ad) = uVar3;
        }
        *(int *)(gp + -0x550) = _DAT_ram_40018014;
        return 0;
      }
    } while (iVar5 != 50000);
  }
  else {
    do {
      *(undefined4 *)(gp + -0x508) = 0x80ff8000;
      *(undefined4 *)(gp + -0x504) = 1;
      *(undefined4 *)(gp + -0x500) = 0x40;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar2 = FUN_ram_00020960();
      iVar1 = _DAT_ram_40018014;
      if (iVar2 != 0) goto LAB_ram_00020d3a;
      iVar5 = iVar5 + 1;
      *(int *)(gp + -0x550) = _DAT_ram_40018014;
      if (iVar1 < 0) {
        if (iVar5 == 50000) {
          return 0x1b;
        }
        uVar3 = 3;
        goto LAB_ram_00020d8e;
      }
    } while (iVar5 != 50000);
  }
  return 0x1b;
}



/* FUNCTION ram:00020df0 FUN_ram_00020df0 */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1 FUN_ram_00020df0(void)

{
  undefined1 uVar1;
  int iVar2;
  
  do {
  } while ((_DAT_ram_40018034 & 0x45) == 0);
  if ((_DAT_ram_40018034 & 4) == 0) {
    iVar2 = FUN_ram_000306b0(1);
    uVar1 = iVar2 != 0;
    if ((bool)uVar1) {
      FUN_ram_000306be(1);
    }
    FUN_ram_000306be(0x7ff);
  }
  else {
    FUN_ram_000306be(0x7ff);
    uVar1 = 3;
  }
  return uVar1;
}



/* FUNCTION ram:00020e3e FUN_ram_00020e3e */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 FUN_ram_00020e3e(int param_1,undefined2 *param_2)

{
  int iVar1;
  undefined4 uVar2;
  
  do {
  } while ((_DAT_ram_40018034 & 0x45) == 0);
  iVar1 = FUN_ram_000306b0(4);
  if (iVar1 == 0) {
    iVar1 = FUN_ram_000306b0(1);
    if (iVar1 == 0) {
      if (_DAT_ram_40018010 == param_1) {
        FUN_ram_000306be(0x7ff);
        if ((_DAT_ram_40018014 & 0xe000) == 0) {
          *param_2 = (short)(_DAT_ram_40018014 >> 0x10);
          uVar2 = 0;
        }
        else {
          uVar2 = 0x13;
          if (((-1 < (int)(_DAT_ram_40018014 << 0x12)) &&
              (uVar2 = 0x10, -1 < (int)(_DAT_ram_40018014 << 0x11))) &&
             (uVar2 = 0, (int)(_DAT_ram_40018014 << 0x10) < 0)) {
            uVar2 = 0xf;
          }
        }
      }
      else {
        FUN_ram_000306be(0x7ff);
        uVar2 = 0x10;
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



/* FUNCTION ram:00020ed4 FUN_ram_00020ed4 */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int FUN_ram_00020ed4(void)

{
  byte *pbVar1;
  int iVar2;
  int iVar3;
  ushort auStack_12 [5];
  
  auStack_12[0] = 1;
  iVar2 = FUN_ram_00030628();
  iVar3 = 0x25;
  if (iVar2 != 0) {
    pbVar1 = (byte *)(gp + -0x7ad);
    if (*(char *)(gp + -0x7ad) != '\x04') {
      *(undefined4 *)(gp + -0x504) = 2;
      *(undefined4 *)(gp + -0x500) = 0xc0;
      *(undefined4 *)(gp + -0x508) = 0;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar2 = FUN_ram_00020df0();
      if (iVar2 != 0) {
        return iVar2;
      }
      *(undefined4 *)(gp + -600) = _DAT_ram_40018014;
      *(undefined4 *)(gp + -0x254) = _DAT_ram_40018018;
      *(undefined4 *)(gp + -0x250) = _DAT_ram_4001801c;
      *(undefined4 *)(gp + -0x24c) = _DAT_ram_40018020;
    }
    if ((*pbVar1 < 3) || (*pbVar1 == 6)) {
      *(undefined4 *)(gp + -0x504) = 3;
      *(undefined4 *)(gp + -0x500) = 0x40;
      *(undefined4 *)(gp + -0x508) = 0;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar2 = FUN_ram_00020e3e(3,auStack_12);
      if (iVar2 != 0) {
        return iVar2;
      }
    }
    if (*pbVar1 == 3) {
      *(uint *)(gp + -0x508) = (uint)auStack_12[0] << 0x10;
      *(undefined4 *)(gp + -0x504) = 3;
      *(undefined4 *)(gp + -0x500) = 0x40;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar2 = FUN_ram_00020df0();
      if (iVar2 != 0) {
        return iVar2;
      }
    }
    if (*pbVar1 == 4) {
      iVar3 = 0;
    }
    else {
      *(uint *)(gp + -0x7fc) = (uint)auStack_12[0];
      *(uint *)(gp + -0x508) = (uint)auStack_12[0] << 0x10;
      *(undefined4 *)(gp + -0x504) = 9;
      *(undefined4 *)(gp + -0x500) = 0xc0;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar3 = FUN_ram_00020df0();
      if (iVar3 == 0) {
        *(undefined4 *)(gp + -0x4f4) = _DAT_ram_40018014;
        *(undefined4 *)(gp + -0x4f0) = _DAT_ram_40018018;
        *(undefined4 *)(gp + -0x4ec) = _DAT_ram_4001801c;
        *(undefined4 *)(gp + -0x4e8) = _DAT_ram_40018020;
      }
    }
  }
  return iVar3;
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



/* FUNCTION ram:000210cc FUN_ram_000210cc */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int FUN_ram_000210cc(undefined4 param_1,uint *param_2)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  
  *(undefined4 *)(gp + -0x504) = 0x10;
  *(undefined4 *)(gp + -0x508) = 8;
  *(undefined4 *)(gp + -0x500) = 0x40;
  *(undefined4 *)(gp + -0x4fc) = 0;
  *(undefined4 *)(gp + -0x4f8) = 0x400;
  FUN_ram_00030632(gp + -0x508);
  iVar1 = FUN_ram_00020768(0x10);
  if (iVar1 == 0) {
    *(undefined4 *)(gp + -0x500) = 0x40;
    *(int *)(gp + -0x508) = *(int *)(gp + -0x7fc) << 0x10;
    *(undefined4 *)(gp + -0x504) = 0x37;
    *(undefined4 *)(gp + -0x4fc) = 0;
    *(undefined4 *)(gp + -0x4f8) = 0x400;
    FUN_ram_00030632(gp + -0x508);
    iVar1 = FUN_ram_00020768(0x37);
    if (iVar1 == 0) {
      *(undefined4 *)(gp + -0x270) = 0xffffffff;
      *(undefined4 *)(gp + -0x268) = 0x30;
      *(undefined4 *)(gp + -0x264) = 2;
      *(undefined4 *)(gp + -0x25c) = 1;
      *(undefined4 *)(gp + -0x26c) = 8;
      *(undefined4 *)(gp + -0x260) = 0;
      FUN_ram_00030676(gp + -0x270);
      *(undefined4 *)(gp + -0x504) = 0x33;
      *(undefined4 *)(gp + -0x508) = 0;
      *(undefined4 *)(gp + -0x500) = 0x40;
      *(undefined4 *)(gp + -0x4fc) = 0;
      *(undefined4 *)(gp + -0x4f8) = 0x400;
      FUN_ram_00030632(gp + -0x508);
      iVar1 = FUN_ram_00020768(0x33);
      if (iVar1 == 0) {
        do {
          if ((_DAT_ram_40018034 & 0x62a) != 0) {
            uVar4 = 0;
            uVar3 = 0;
            goto LAB_ram_000211d4;
          }
          iVar2 = FUN_ram_000306b0(0x200000);
        } while (iVar2 == 0);
        uVar3 = FUN_ram_0003069c();
        do {
          uVar4 = 0;
          if ((_DAT_ram_40018034 & 0x62a) != 0) goto LAB_ram_000211d4;
          iVar2 = FUN_ram_000306b0(0x200000);
        } while (iVar2 == 0);
        uVar4 = FUN_ram_0003069c();
LAB_ram_000211d4:
        iVar2 = FUN_ram_000306b0(8);
        if (iVar2 == 0) {
          iVar2 = FUN_ram_000306b0(2);
          if (iVar2 == 0) {
            iVar2 = FUN_ram_000306b0(0x20);
            if (iVar2 == 0) {
              iVar2 = FUN_ram_000306b0(0x200);
              if (iVar2 == 0) {
                FUN_ram_000306be(0x7ff);
                param_2[1] = uVar3 << 0x18 | uVar3 >> 0x18 | (uVar3 & 0xff00) << 8 |
                             uVar3 >> 8 & 0xff00;
                *param_2 = uVar4 >> 8 & 0xff00 |
                           uVar4 << 0x18 | uVar4 >> 0x18 | (uVar4 & 0xff00) << 8;
              }
              else {
                FUN_ram_000306be(0x200);
                iVar1 = 7;
              }
            }
            else {
              FUN_ram_000306be(0x20);
              iVar1 = 6;
            }
          }
          else {
            FUN_ram_000306be(2);
            iVar1 = 2;
          }
        }
        else {
          FUN_ram_000306be(8);
          iVar1 = 4;
        }
      }
    }
  }
  return iVar1;
}



/* FUNCTION ram:00021290 FUN_ram_00021290 */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int FUN_ram_00021290(int param_1)

{
  int iVar1;
  undefined4 uVar2;
  undefined4 uStack_28;
  int iStack_24;
  
  uStack_28 = 0;
  iStack_24 = 0;
  uVar2 = 2;
  if (param_1 == 0) {
    uVar2 = 0;
  }
  iVar1 = 0xe;
  if (-1 < _DAT_ram_40018014 << 6) {
    iVar1 = FUN_ram_000210cc(*(undefined2 *)(gp + -0x7fc),&uStack_28);
    if (iVar1 == 0) {
      iVar1 = 0x2c;
      *(byte *)(gp + -0x7f8) = (byte)((uint)iStack_24 >> 0x10) & 0x80;
      if (iStack_24 << 0xd < 0) {
        *(int *)(gp + -0x508) = *(int *)(gp + -0x7fc) << 0x10;
        *(undefined4 *)(gp + -0x504) = 0x37;
        *(undefined4 *)(gp + -0x500) = 0x40;
        *(undefined4 *)(gp + -0x4fc) = 0;
        *(undefined4 *)(gp + -0x4f8) = 0x400;
        FUN_ram_00030632(gp + -0x508);
        iVar1 = FUN_ram_00020768(0x37);
        if (iVar1 == 0) {
          *(undefined4 *)(gp + -0x508) = uVar2;
          *(undefined4 *)(gp + -0x504) = 6;
          *(undefined4 *)(gp + -0x500) = 0x40;
          *(undefined4 *)(gp + -0x4fc) = 0;
          *(undefined4 *)(gp + -0x4f8) = 0x400;
          FUN_ram_00030632(gp + -0x508);
          iVar1 = FUN_ram_00020768(6);
        }
      }
    }
  }
  return iVar1;
}



/* FUNCTION ram:0002134c FUN_ram_0002134c */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int FUN_ram_0002134c(uint param_1)

{
  int iVar1;
  
  if (*(byte *)(gp + -0x7ad) != 3) {
    iVar1 = 0;
    if (((*(byte *)(gp + -0x7ad) < 3) && (iVar1 = 0x27, param_1 < 2)) &&
       (iVar1 = FUN_ram_00021290(param_1 & 0xff), iVar1 == 0)) {
      _DAT_ram_40018004 = param_1 << 0xb | _DAT_ram_40018004 & 0xffffe7ff;
    }
    return iVar1;
  }
  return 0x27;
}



/* FUNCTION ram:000213a4 FUN_ram_000213a4 */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int FUN_ram_000213a4(void)

{
  int iVar1;
  undefined4 uVar2;
  undefined2 uStack_24;
  undefined1 uStack_22;
  undefined4 uStack_20;
  undefined2 auStack_1c [2];
  undefined4 uStack_18;
  undefined4 uStack_14;
  
  FUN_ram_00030534(0x30,1);
  FUN_ram_00030516(0x402,1);
  auStack_1c[0] = 0x1f00;
  uStack_18 = 3;
  uStack_14 = 0x18;
  FUN_ram_000302ba(0x40011000,auStack_1c);
  uStack_18 = 3;
  auStack_1c[0] = 4;
  uStack_14 = 0x18;
  FUN_ram_000302ba(&DAT_ram_40011400,auStack_1c);
  auStack_1c[0] = 0x80;
  uStack_14 = 0x48;
  FUN_ram_000302ba(&DAT_ram_40011400,auStack_1c);
  FUN_ram_000305a4();
  uStack_24 = 0x41;
  uStack_20 = 1;
  uStack_22 = 0;
  FUN_ram_0003044c(&uStack_24);
  iVar1 = FUN_ram_00020bd2();
  if (((((iVar1 == 0) && (iVar1 = FUN_ram_00020ed4(), iVar1 == 0)) &&
       (iVar1 = FUN_ram_000203a8(gp + -0x2e0), iVar1 == 0)) &&
      ((iVar1 = FUN_ram_000207ec((uint)*(ushort *)(gp + -0x28c) << 0x10), iVar1 == 0 &&
       (iVar1 = FUN_ram_0002134c(1), iVar1 == 0)))) || (*(char *)(gp + -0x7ad) == '\x03')) {
    uVar2 = 0xd;
    if (1 < *(byte *)(gp + -0x28a)) {
      uVar2 = 4;
    }
    FUN_ram_00020386(uVar2);
    DAT_ram_20000098 = 0;
    iVar1 = 0;
  }
  *(undefined4 *)(gp + -0x550) = _DAT_ram_40018014;
  return iVar1;
}



/* FUNCTION ram:00021490 FUN_ram_00021490 */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int FUN_ram_00021490(byte *param_1,uint param_2)

{
  undefined1 uVar1;
  ushort uVar2;
  int iVar3;
  int iVar4;
  byte bVar5;
  undefined2 uStack_44;
  undefined1 uStack_42;
  undefined4 uStack_40;
  undefined2 auStack_3c [2];
  undefined4 uStack_38;
  undefined4 uStack_34;
  
  *(undefined1 *)(gp + -0x7ad) = 0;
  if (param_2 < 8) {
    *(short *)(gp + -0x514) = (short)param_2;
  }
  else {
    *(undefined2 *)(gp + -0x514) = 7;
  }
  *(undefined1 *)(gp + -0x7f8) = 0x80;
  FUN_ram_00030534(0x30,1);
  FUN_ram_00030516(0x402,1);
  auStack_3c[0] = 0x1f00;
  uStack_34 = 0x18;
  uStack_38 = 3;
  FUN_ram_000302ba(0x40011000,auStack_3c);
  auStack_3c[0] = 4;
  uStack_34 = 0x18;
  uStack_38 = 3;
  FUN_ram_000302ba(&DAT_ram_40011400,auStack_3c);
  uStack_34 = 0x48;
  auStack_3c[0] = 0x80;
  FUN_ram_000302ba(&DAT_ram_40011400,auStack_3c);
  FUN_ram_000305a4();
  uStack_44 = 0x41;
  uStack_40 = 1;
  uStack_42 = 0;
  FUN_ram_0003044c(&uStack_44);
  param_1[2] = 0x80;
  param_1[3] = 0;
  iVar3 = FUN_ram_000209a6();
  if ((iVar3 == 0) && (iVar3 = FUN_ram_00020ed4(), iVar3 == 0)) {
    *(short *)(param_1 + 2) = *(short *)(param_1 + 2) + 1;
    iVar3 = FUN_ram_000203a8(gp + -0x2e0);
    if (iVar3 == 0) {
      uVar2 = *(ushort *)(gp + -0x28c);
      *(short *)(param_1 + 2) = *(short *)(param_1 + 2) + 1;
      iVar4 = FUN_ram_000207ec((uint)uVar2 << 0x10);
      iVar3 = iVar4;
      if (iVar4 == 0) {
        uVar1 = *(undefined1 *)(gp + -0x510);
        *(short *)(param_1 + 2) = *(short *)(param_1 + 2) + 1;
        if (*(byte *)(gp + -0x7ad) == 3) {
          iVar3 = FUN_ram_0001e8f2();
          *(short *)(param_1 + 2) = (short)*(undefined4 *)(gp + -0x55c);
          bVar5 = *(byte *)(gp + -0x28a);
          goto LAB_ram_000215c0;
        }
        iVar3 = FUN_ram_0002134c(uVar1);
        if (iVar3 == 0x2c) {
          *(undefined1 *)(gp + -0x510) = 0;
        }
        else if (iVar3 != 0) goto LAB_ram_00021670;
        *(short *)(param_1 + 2) = *(short *)(param_1 + 2) + 1;
        if ((*(byte *)(gp + -0x28a) < 2) && (3 < *(ushort *)(gp + -0x514))) {
          *(undefined2 *)(gp + -0x514) = 3;
        }
        _DAT_ram_40018004 = (uint)*(byte *)(gp + -0x510) << 0xb | _DAT_ram_40018004 & 0xffffe7ff;
        _DAT_ram_40021004 = _DAT_ram_40021004 & 0xffffff7f;
        FUN_ram_00020386(*(undefined1 *)((uint)*(ushort *)(gp + -0x514) + gp + -0x7d8));
        DAT_ram_20000098 = 1;
        *(undefined2 *)(param_1 + 2) = *(undefined2 *)(gp + -0x28c);
        iVar3 = iVar4;
      }
    }
  }
LAB_ram_00021670:
  bVar5 = *(byte *)(gp + -0x7ad) | *(byte *)(gp + -0x7f8);
LAB_ram_000215c0:
  *param_1 = bVar5;
  *(undefined4 *)(param_1 + 4) = *(undefined4 *)(gp + -0x550);
  return iVar3;
}
