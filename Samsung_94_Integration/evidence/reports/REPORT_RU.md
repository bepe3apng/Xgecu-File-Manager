# Оставшаяся база eMMC: RPMB и CID

{"source_records": 364, "source_integrity_checks": 364, "unique_sector_payloads": 138, "auxiliary": 2, "known44": 44, "remaining": 94, "remaining_cid_native_candidates": 0, "remaining_rpmb_signature": 11, "remaining_ram_verified": 10}

Все 364 исходные записи проверены по SHA с реконструкцией упаковочных хвостов. Сравнение payload по секторам не доказывает пригодность контейнера для загрузки.
RPMB: эмуляция ограничена RAM до save; helpers validation подменены успехом. Постоянное сохранение не проверено. CID: найденный gate не подтверждает весь маршрут записи CID.

| Образ | Байты | CID native/gate | RPMB |
|---|---:|---|---|
| KLM4G1FE3B-B001.bin | 131104 | False / False | Сигнатура не найдена |
| KLM4G1FE3B-B001_FFFFFFFF.bin | 131088 | False / False | Сигнатура не найдена |
| KLM4G1YE4C-B001_M4G1YC_VHX1.bin | 270336 | False / False | Сигнатура не найдена |
| KLM8G1GEAC-B031_M8G1GC_VMX0_BABAK_NURI_230592CD.bin | 143376 | False / False | Сигнатура не найдена |
| KLM8G1GEND-B031_8GND3R_VNC0_BABAK_NURI_F4B17E9F.bin | 258064 | False / False | RAM PASS |
| KLM8G1WE4A-A001.bin | 131104 | False / False | Сигнатура не найдена |
| KLM8G1WE4A-A001_00000000.bin | 131088 | False / False | Сигнатура не найдена |
| KLM8G1WEMB-B011.bin | 157728 | False / False | Сигнатура не найдена |
| KLM8G1WEMB-B031.bin | 157728 | False / False | Сигнатура не найдена |
| KLM8G2FE3B-B001.bin | 131104 | False / False | Сигнатура не найдена |
| KLM8G2YE4C-C001.bin | 131104 | False / False | Сигнатура не найдена |
| KLMAG2GE2A-A001.bin | 131104 | False / False | Сигнатура не найдена |
| KLMAG2GE2A-A001_90010000.bin | 131088 | False / False | Сигнатура не найдена |
| KLMAG2GE2A-A002_MAG2GA_VH20_BABAK_NURI_20770800.bin | 131088 | False / False | Сигнатура не найдена |
| KLMAG2GE4A-A001.bin | 131104 | False / False | Сигнатура не найдена |
| KLMAG2GE4A-A002.bin | 131104 | False / False | Сигнатура не найдена |
| KLMAG2GEAC-B001.bin | 143392 | False / False | Сигнатура не найдена |
| KLMAG2GEAC-B001_3102A8B2.bin | 143376 | False / False | Сигнатура не найдена |
| KLMAG2GEAC-B031_MAG2GC_VMX0_BABAK_NURI_F616E9A3.bin | 143376 | False / False | Сигнатура не найдена |
| KLMAG2GEND-B031_AGND3R_VNC0_BABAK_NURI_5CB2269F.bin | 258064 | False / False | RAM PASS |
| KLMAG2WE4A-A002.bin | 131104 | False / False | Сигнатура не найдена |
| KLMAG2WEMB-B031.bin | 157728 | False / False | Сигнатура не найдена |
| KLMAG2WEPD_Rev00.bin | 258064 | False / False | Сигнатура не найдена |
| KLMAG4FE4B-B002.bin | 131104 | False / False | Сигнатура не найдена |
| KLMAG4FE4B-B002_B12F2825.bin | 131088 | False / False | Сигнатура не найдена |
| KLMAG4FEAB-B002.bin | 143392 | False / False | Сигнатура не найдена |
| KLMAG4FEJA-A001.bin | 131104 | False / False | Сигнатура не найдена |
| KLMAG4FEJA-A001_4968834C.bin | 131088 | False / False | Сигнатура не найдена |
| KLMAG4FEJA-A001_V2.bin | 131584 | False / False | Сигнатура не найдена |
| KLMAG4FEJA-A002.bin | 131104 | False / False | Сигнатура не найдена |
| KLMAG4FEJA-A003.bin | 131584 | False / False | Сигнатура не найдена |
| KLMBG4GE2A-A001.bin | 131104 | False / False | Сигнатура не найдена |
| KLMBG4GE2A-A001_90010000.bin | 130064 | False / False | Сигнатура не найдена |
| KLMBG4GEAC-B001.bin | 143392 | False / False | Сигнатура не найдена |
| KLMBG4GEAC-B031_MBG4GC_VMX0_BABAK_NURI_421F4259.bin | 143376 | False / False | Сигнатура не найдена |
| KLMBG4WE4A-A001.bin | 131104 | False / False | Сигнатура не найдена |
| KLMBG4WEBC-B031_BWBC3R_VNX1_BABAK_NURI_0689A54F.bin | 202768 | False / False | Сигнатура не найдена |
| KLMBG4WEBD_BWBD3R_VNX1.bin | 202768 | False / False | Сигнатура не найдена |
| KLMBG8FE4B-B001.bin | 131104 | False / False | Сигнатура не найдена |
| KLMBG8FE4B-B001_847F2A25.bin | 131088 | False / False | Сигнатура не найдена |
| KLMCG8GE4A-A001.bin | 131104 | False / False | Сигнатура не найдена |
| KLMCG8GE4A-A001_00000000.bin | 131088 | False / False | Сигнатура не найдена |
| KLMCG8GEND-B031_7697F6B1.bin | 258064 | False / False | RAM PASS |
| KMDD60018M-B320_REV0.bin | 260112 | False / False | RAM PASS |
| KMDX60018M-B425_DX68MB | 1048592 | False / False | Сигнатура не найдена |
| KMF310012M-B305_F312MB_Rev06.bin | 262160 | False / False | RAM PASS |
| KMF5X0005A-A210_038C1651.bin | 157712 | False / False | Сигнатура не найдена |
| KMF720012M-F722MB_B214_VPX0.bin | 258064 | False / False | Сигнатура не найдена |
| KMFN10012M-B2148GB@BGA221_0x6.bin | 270336 | False / False | UcError: Invalid memory write (UC_ERR_WRITE_UNMAPPED) |
| KMFN10012M-B214_FN12MB_VNC0_BABAK_NURI_53B9B37C.bin | 258064 | False / False | RAM PASS |
| KMFNX0012M-B214_FNX2MB_Rev1.bin | 258064 | False / False | Сигнатура не найдена |
| KMFNX0012M-B214_FNX2MB_Rev6.bin | 258064 | False / False | Сигнатура не найдена |
| KMI2U000MA-B800.bin | 131104 | False / False | Сигнатура не найдена |
| KMI8U000MA-B605.bin | 131104 | False / False | Сигнатура не найдена |
| KMJ5U000WA-B409.bin | 131104 | False / False | Сигнатура не найдена |
| KMJ5X000WM-B413_J5XWMB_VPX0_33FC7317.bin | 157712 | False / False | Сигнатура не найдена |
| KMK2U000VM-B604.bin | 131104 | False / False | Сигнатура не найдена |
| KMK5W000VM-B312.bin | 143392 | False / False | Сигнатура не найдена |
| KMK5X000VM-B314.bin | 157728 | False / False | Сигнатура не найдена |
| KMK5X000YM-B314.bin | 157728 | False / False | Сигнатура не найдена |
| KMK8U000VM-B410.bin | 131104 | False / False | Сигнатура не найдена |
| KMK8X000VM-B412_K8XVMB_VPX0_7FABE277.bin | 157712 | False / False | Сигнатура не найдена |
| KMK8X000VM-B412_K8XVMB_VPX0_R1_00_BABAK_NURI_282EC1A6_.bin | 157712 | False / False | Сигнатура не найдена |
| KMKTS000VM-B604.bin | 131104 | False / False | Сигнатура не найдена |
| KMKUS000VM-B410.bin | 131104 | False / False | Сигнатура не найдена |
| KMKZS000VM-BA04.bin | 131104 | False / False | Сигнатура не найдена |
| KML5U000HM-B505.bin | 131104 | False / False | Сигнатура не найдена |
| KML7X000HM-B505_L7XHMB_VPX0_BABAK_NURI_29B5BDD4.bin | 157712 | False / False | Сигнатура не найдена |
| KMN5W000ZM-B207.bin | 143392 | False / False | Сигнатура не найдена |
| KMN9W000RM-B203.bin | 143392 | False / False | Сигнатура не найдена |
| KMNJS000ZM-B205.bin | 131104 | False / False | Сигнатура не найдена |
| KMQ310006A-B419_Q316AB_VNC0_BABAK_NURI_F2E15A33.bin | 258064 | False / False | RAM PASS |
| KMQ310013M-B419_Q313MB_VNC0_R1_02_BABAK_NURI_CF3534BD.bin | 258064 | False / False | RAM PASS |
| KMQ72000SM-B316_8GB@BGA221+LPDDR38Gb.bin | 258064 | False / False | Сигнатура не найдена |
| KMQ820013M-B419_16GB@BGA221.bin | 258064 | False / False | Сигнатура не найдена |
| KMQ8X000SA-B414-Q8XSAB_VPX0_BABAK_NURI_AE036BE5.bin | 157712 | False / False | Сигнатура не найдена |
| KMQN10006M-B318_QN16MB_VNC0_BABAK_NURI_DED6C84B.bin | 258064 | False / False | RAM PASS |
| KMQN1000SM-B316_QN1SMB_VNC0_BABAK_NURI_AE9C4EB0.bin | 258064 | False / False | RAM PASS |
| KMQNW000SM-B316_QNW00M_VMX0_BABAK_NURI_C30470F3.bin | 143376 | False / False | Сигнатура не найдена |
| KMR4Z0001A-B803_32GB@BGA221.bin | 270336 | False / False | Сигнатура не найдена |
| KMR4Z0001A-B803_D6B2CCCE.bin | 202768 | False / False | Сигнатура не найдена |
| KMR4Z0001A-B803_R4Z1AB_VNX1.bin | 262160 | False / False | Сигнатура не найдена |
| KMR8X0001M-B608_R8X1MB_VPX0_BABAK_NURI_9C36FC08.bin | 157712 | False / False | Сигнатура не найдена |
| KMRNW0001M-B503_RNW00M_VMX0.bin | 143376 | False / False | Сигнатура не найдена |
| KMV3U000LM-B304.bin | 131104 | False / False | Сигнатура не найдена |
| KMV3W000LM-B310.bin | 143392 | False / False | Сигнатура не найдена |
| KMVTU000LM-B503.bin | 131104 | False / False | Сигнатура не найдена |
| KMVYL000LM-B503.bin | 131104 | False / False | Сигнатура не найдена |
| KLM4G1FEAC-B031.bin | 143408 | False / False | Сигнатура не найдена |
| KLM4G1FEPD-B031.bin | 258096 | False / False | Сигнатура не найдена |
| KLM8G1WE4A-A001_rev0A.bin | 131120 | False / False | Сигнатура не найдена |
| KMFJ20005A-B213.bin | 258096 | False / False | Сигнатура не найдена |
| KMR310001M-B611_1EAAD24F.bin | 258096 | False / False | Сигнатура не найдена |
| KMR820001M-B609_9750711F.bin | 258096 | False / False | Сигнатура не найдена |
