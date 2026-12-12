/* No application dependencies. Fixed AArch64 instruction followed by RET. */
__asm__(".text\n.balign 4\n.global fixture_value\n.type fixture_value,%function\n"
        "fixture_value:\n mov w0,#17\n ret\n.size fixture_value,.-fixture_value\n");
__attribute__((section(".data.rel.ro"))) unsigned fixture_relro = 0x12345678;
unsigned fixture_rw = 42;
