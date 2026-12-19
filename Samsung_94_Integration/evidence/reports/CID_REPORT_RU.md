# CID: оставшиеся маршруты и профили

{"payloads_scanned": 94, "with_vendor62": 83, "with_cid_unlock": 18, "with_state_precondition": 43, "state_emulation_cases": 235, "full_cid_route_verified": 0, "hardware_operations": false}

Наличие констант и локальное исполнение проверки состояния не доказывают запись CID. Проверяется только переход TST/BEQ на синтетических значениях состояния.
Текущий сервис использует CMD62(0xefac62ec), CMD62(0x00cced82), CMD26. Для других семейств необходимо установить весь маршрут и параметры загрузки/восстановления.
FW_CFG.bin содержит список имён по 16 байт, а не таблицу электрических режимов.

| Образ | vendor62 | unlock CID | TST 0x180 проверен |
|---|---:|---:|---|
| KLM4G1FE3B-B001.bin | 1 | 0 | False |
| KLM4G1FE3B-B001_FFFFFFFF.bin | 1 | 0 | False |
| KLM4G1YE4C-B001_M4G1YC_VHX1.bin | 7 | 0 | False |
| KLM8G1GEAC-B031_M8G1GC_VMX0_BABAK_NURI_230592CD.bin | 1 | 1 | False |
| KLM8G1GEND-B031_8GND3R_VNC0_BABAK_NURI_F4B17E9F.bin | 1 | 0 | True |
| KLM8G1WE4A-A001.bin | 1 | 0 | True |
| KLM8G1WE4A-A001_00000000.bin | 1 | 0 | True |
| KLM8G1WEMB-B011.bin | 1 | 0 | True |
| KLM8G1WEMB-B031.bin | 1 | 0 | True |
| KLM8G2FE3B-B001.bin | 1 | 0 | False |
| KLM8G2YE4C-C001.bin | 1 | 0 | False |
| KLMAG2GE2A-A001.bin | 1 | 0 | True |
| KLMAG2GE2A-A001_90010000.bin | 1 | 0 | True |
| KLMAG2GE2A-A002_MAG2GA_VH20_BABAK_NURI_20770800.bin | 1 | 0 | True |
| KLMAG2GE4A-A001.bin | 1 | 0 | False |
| KLMAG2GE4A-A002.bin | 1 | 0 | False |
| KLMAG2GEAC-B001.bin | 1 | 1 | True |
| KLMAG2GEAC-B001_3102A8B2.bin | 1 | 1 | True |
| KLMAG2GEAC-B031_MAG2GC_VMX0_BABAK_NURI_F616E9A3.bin | 1 | 1 | True |
| KLMAG2GEND-B031_AGND3R_VNC0_BABAK_NURI_5CB2269F.bin | 1 | 0 | True |
| KLMAG2WE4A-A002.bin | 1 | 0 | False |
| KLMAG2WEMB-B031.bin | 1 | 0 | True |
| KLMAG2WEPD_Rev00.bin | 0 | 0 | False |
| KLMAG4FE4B-B002.bin | 1 | 0 | False |
| KLMAG4FE4B-B002_B12F2825.bin | 1 | 0 | False |
| KLMAG4FEAB-B002.bin | 1 | 1 | True |
| KLMAG4FEJA-A001.bin | 1 | 1 | False |
| KLMAG4FEJA-A001_4968834C.bin | 1 | 1 | False |
| KLMAG4FEJA-A001_V2.bin | 2 | 0 | False |
| KLMAG4FEJA-A002.bin | 1 | 1 | False |
| KLMAG4FEJA-A003.bin | 1 | 0 | False |
| KLMBG4GE2A-A001.bin | 1 | 0 | False |
| KLMBG4GE2A-A001_90010000.bin | 1 | 0 | True |
| KLMBG4GEAC-B001.bin | 1 | 1 | True |
| KLMBG4GEAC-B031_MBG4GC_VMX0_BABAK_NURI_421F4259.bin | 1 | 1 | False |
| KLMBG4WE4A-A001.bin | 1 | 0 | False |
| KLMBG4WEBC-B031_BWBC3R_VNX1_BABAK_NURI_0689A54F.bin | 1 | 0 | True |
| KLMBG4WEBD_BWBD3R_VNX1.bin | 1 | 0 | True |
| KLMBG8FE4B-B001.bin | 1 | 0 | False |
| KLMBG8FE4B-B001_847F2A25.bin | 1 | 0 | False |
| KLMCG8GE4A-A001.bin | 1 | 0 | False |
| KLMCG8GE4A-A001_00000000.bin | 1 | 0 | False |
| KLMCG8GEND-B031_7697F6B1.bin | 1 | 0 | True |
| KMDD60018M-B320_REV0.bin | 0 | 0 | False |
| KMDX60018M-B425_DX68MB | 16 | 0 | False |
| KMF310012M-B305_F312MB_Rev06.bin | 6 | 0 | True |
| KMF5X0005A-A210_038C1651.bin | 1 | 0 | True |
| KMF720012M-F722MB_B214_VPX0.bin | 0 | 0 | False |
| KMFN10012M-B2148GB@BGA221_0x6.bin | 6 | 0 | True |
| KMFN10012M-B214_FN12MB_VNC0_BABAK_NURI_53B9B37C.bin | 1 | 0 | True |
| KMFNX0012M-B214_FNX2MB_Rev1.bin | 0 | 0 | False |
| KMFNX0012M-B214_FNX2MB_Rev6.bin | 0 | 0 | False |
| KMI2U000MA-B800.bin | 1 | 0 | False |
| KMI8U000MA-B605.bin | 1 | 0 | False |
| KMJ5U000WA-B409.bin | 1 | 0 | True |
| KMJ5X000WM-B413_J5XWMB_VPX0_33FC7317.bin | 1 | 0 | True |
| KMK2U000VM-B604.bin | 1 | 0 | False |
| KMK5W000VM-B312.bin | 1 | 1 | True |
| KMK5X000VM-B314.bin | 1 | 0 | True |
| KMK5X000YM-B314.bin | 1 | 0 | True |
| KMK8U000VM-B410.bin | 1 | 0 | False |
| KMK8X000VM-B412_K8XVMB_VPX0_7FABE277.bin | 1 | 0 | True |
| KMK8X000VM-B412_K8XVMB_VPX0_R1_00_BABAK_NURI_282EC1A6_.bin | 1 | 0 | True |
| KMKTS000VM-B604.bin | 1 | 0 | False |
| KMKUS000VM-B410.bin | 1 | 0 | False |
| KMKZS000VM-BA04.bin | 1 | 0 | False |
| KML5U000HM-B505.bin | 1 | 0 | True |
| KML7X000HM-B505_L7XHMB_VPX0_BABAK_NURI_29B5BDD4.bin | 1 | 0 | True |
| KMN5W000ZM-B207.bin | 1 | 1 | True |
| KMN9W000RM-B203.bin | 1 | 1 | True |
| KMNJS000ZM-B205.bin | 1 | 0 | False |
| KMQ310006A-B419_Q316AB_VNC0_BABAK_NURI_F2E15A33.bin | 1 | 0 | True |
| KMQ310013M-B419_Q313MB_VNC0_R1_02_BABAK_NURI_CF3534BD.bin | 1 | 0 | True |
| KMQ72000SM-B316_8GB@BGA221+LPDDR38Gb.bin | 0 | 0 | False |
| KMQ820013M-B419_16GB@BGA221.bin | 0 | 0 | False |
| KMQ8X000SA-B414-Q8XSAB_VPX0_BABAK_NURI_AE036BE5.bin | 1 | 0 | True |
| KMQN10006M-B318_QN16MB_VNC0_BABAK_NURI_DED6C84B.bin | 1 | 0 | True |
| KMQN1000SM-B316_QN1SMB_VNC0_BABAK_NURI_AE9C4EB0.bin | 1 | 0 | True |
| KMQNW000SM-B316_QNW00M_VMX0_BABAK_NURI_C30470F3.bin | 1 | 1 | True |
| KMR4Z0001A-B803_32GB@BGA221.bin | 5 | 0 | False |
| KMR4Z0001A-B803_D6B2CCCE.bin | 1 | 0 | True |
| KMR4Z0001A-B803_R4Z1AB_VNX1.bin | 5 | 0 | False |
| KMR8X0001M-B608_R8X1MB_VPX0_BABAK_NURI_9C36FC08.bin | 1 | 0 | True |
| KMRNW0001M-B503_RNW00M_VMX0.bin | 1 | 1 | False |
| KMV3U000LM-B304.bin | 1 | 0 | False |
| KMV3W000LM-B310.bin | 1 | 1 | False |
| KMVTU000LM-B503.bin | 1 | 0 | False |
| KMVYL000LM-B503.bin | 1 | 1 | False |
| KLM4G1FEAC-B031.bin | 1 | 1 | False |
| KLM4G1FEPD-B031.bin | 0 | 0 | False |
| KLM8G1WE4A-A001_rev0A.bin | 1 | 0 | True |
| KMFJ20005A-B213.bin | 0 | 0 | False |
| KMR310001M-B611_1EAAD24F.bin | 0 | 0 | False |
| KMR820001M-B609_9750711F.bin | 0 | 0 | False |

## Препятствия

VNC0 старой ветки: отличие gate и упакованного поля заголовка +0x0c; нельзя переносить max(source_version, chip_version) как установленную семантику.
RAW/другие контейнеры: требуется карта секций, литералов и контрольной суммы. Невалидное обращение в эмуляции не устраняется произвольным отображением памяти.
Высокоэнтропийный VPX0: преобразование payload не восстановлено. Отсутствие сигнатуры в таком файле не означает отсутствие RPMB/CID.
GUI и EXE не расширены этими результатами. USB и оборудование не использовались.
