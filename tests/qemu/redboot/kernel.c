// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
//
// Kernel for the RedBoot test. It checks the data behind it, which run_redboot.py
// appends, and reports the result on the serial console.

#define UART		((volatile unsigned char *)0xb80003f8)
#define UART_LSR	5
#define UART_LSR_THRE	0x20

struct payload {
	unsigned int len;
	unsigned int sum;
	unsigned char data[];
};

// has to match KERNEL_ADDR + KERNEL_CODE_SIZE in run_redboot.py
#define PAYLOAD		((const struct payload *)0x80042000)

static void print(const char *s)
{
	for (; *s; s++) {
		while (!(UART[UART_LSR] & UART_LSR_THRE))
			;
		UART[0] = *s;
	}
}

void __attribute__((noreturn, section(".text.startup"))) _start(void)
{
	unsigned int sum = 0;
	unsigned int i;

	for (i = 0; i < PAYLOAD->len; i++)
		sum = sum * 31 + PAYLOAD->data[i];

	if (sum == PAYLOAD->sum)
		print("\r\ntest kernel: OK\r\n");
	else
		print("\r\ntest kernel: corrupted\r\n");

	for (;;)
		;
}
