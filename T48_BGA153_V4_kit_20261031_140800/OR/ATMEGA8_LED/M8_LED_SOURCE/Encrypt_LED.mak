CC = iccavr
CFLAGS =  -ID:\icc\include\ -DATMega8  -l -g -Mavr_enhanced_small -Wa-W 
ASFLAGS = $(CFLAGS)  -Wa-g
LFLAGS =  -LD:\icc\lib\ -g -Wl-W -bfunc_lit:0x26.0x2000 -dram_end:0x45f -bdata:0x60.0x45f -dhwstk_size:16 -beeprom:1.512 -fihx_coff -S2
FILES = LED_test.o 

Encrypt_LED:	$(FILES)
	$(CC) -o Encrypt_LED $(LFLAGS) @Encrypt_LED.lk  
LED_test.o: D:/icc/include/iot13v.h D:/icc/include/macros.h
LED_test.o:	E:\MiniWork\ATMEGA8\M8_LED_SOURCE\LED_test.c
	$(CC) -c $(CFLAGS) E:\MiniWork\ATMEGA8\M8_LED_SOURCE\LED_test.c
