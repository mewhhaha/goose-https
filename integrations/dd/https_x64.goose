// Direct x86-64 fast paths for the trusted DD HTTPS worker runner.
// Installed only in the private DD worker linker; never exposed to guests.
// Preserves exact argument bounds, guest memory64 bounds, B19 exact CA file
// equality and EOF verification, and CPUID feature detection with portable fallback.

// Extend GL_FEATURES feature bitmask (after gl_probe_fma) with:
//   bit 2 (0x4): AES-NI (CPUID.1.ECX[25]) + PCLMULQDQ (ECX[1]) + SSSE3 (ECX[9])
//   bit 3 (0x8): SHA-NI (CPUID.7.0.EBX[29]) + SSSE3 (CPUID.1.ECX[9])
//   bit 4 (0x10): BMI2 (CPUID.7.0.EBX[8]) + ADX (CPUID.7.0.EBX[19])
//   bit 5 (0x20): AVX + OSXSAVE + XCR0[2:1]==11 + AES-NI + PCLMULQDQ + SSSE3
// Also initialize GL_HTTPS_VDSO (optional Linux vDSO __vdso_clock_gettime pointer, 0 = syscall
// fallback) and pre-allocate/pre-fault GL_HTTPS_SCRATCH (64 KiB scratch buffer for dd_file_equal).
fn dd_probe_crypto(a: X64Asm&) {
    let chk_leaf7 = x64_new_label(a);
    let chk_bmi2 = x64_new_label(a);
    let done = x64_new_label(a);
    x64_xor_rr(a, false, RAX, RAX);
    x64_mov_mr(a, true, R15, GL_HTTPS_VDSO, RAX);
    x64_mov_mr(a, true, R15, GL_HTTPS_SCRATCH, RAX);
    x64_push(a, RBX);
    x64_push(a, RBP);
    x64_push(a, RDI);
    x64_push(a, RSI);
    x64_push(a, R8);
    x64_push(a, R9);
    x64_push(a, R10);
    x64_push(a, R11);
    x64_push(a, R12);
    x64_push(a, R13);

    // Resolve Linux kernel linux-vdso.so.1 __vdso_clock_gettime from auxv
    // AT_SYSINFO_EHDR (33) using live startup R8=argc, R9=argv. Any missing,
    // malformed or out-of-bounds ELF structure leaves GL_HTTPS_VDSO=0 (SYS_clock_gettime).
    let vdso_done = x64_new_label(a);
    let env_loop = x64_new_label(a);
    let aux_loop = x64_new_label(a);
    let have_ehdr = x64_new_label(a);
    let ph_loop = x64_new_label(a);
    let ph_chk_dyn = x64_new_label(a);
    let ph_next = x64_new_label(a);
    let dyn_loop = x64_new_label(a);
    let dyn_next = x64_new_label(a);
    let dyn_done = x64_new_label(a);
    let sym_loop = x64_new_label(a);
    let sym_next = x64_new_label(a);

    // Scratch [RSP+0..95]: ehdr, load_bias, load_end, dyn_vaddr, dyn_filesz,
    // hash_vaddr, strtab_vaddr, symtab_vaddr, strsz, syment, have_load, ph_end_off.
    x64_sub_ri(a, true, RSP, 96);
    x64_xor_rr(a, false, RAX, RAX);
    for off in 12 { x64_mov_mr(a, true, RSP, (off as i32) * 8, RAX); }

    x64_cmp_ri(a, true, R8, 0);
    x64_jcc(a, CC_L, vdso_done);
    x64_cmp_ri(a, true, R8, 1048576);
    x64_jcc(a, CC_A, vdso_done);
    // RSI = argv + (argc + 1) * 8 = envp
    x64_lea_disp(a, RAX, R8, 1);
    x64_shift_imm(a, true, 4, RAX, 3);
    x64_mov_rr(a, true, RSI, R9);
    x64_add_rr(a, true, RSI, RAX);

    // Skip envp[] up to 65536 pointers until NULL.
    x64_mov_ri32(a, RCX, 65536);
    x64_bind(a, env_loop);
    x64_mov_rm(a, true, RAX, RSI, 0);
    x64_add_ri(a, true, RSI, 8);
    x64_test_rr(a, true, RAX, RAX);
    let env_end = x64_new_label(a);
    x64_jcc(a, CC_E, env_end);
    x64_sub_ri(a, true, RCX, 1);
    x64_jcc(a, CC_NE, env_loop);
    x64_jmp(a, vdso_done);

    // Walk auxv[] (type, val) pairs up to 256 entries for AT_SYSINFO_EHDR (33).
    x64_bind(a, env_end);
    x64_mov_ri32(a, RCX, 256);
    x64_bind(a, aux_loop);
    x64_mov_rm(a, true, RAX, RSI, 0);
    x64_mov_rm(a, true, RDX, RSI, 8);
    x64_add_ri(a, true, RSI, 16);
    x64_test_rr(a, true, RAX, RAX);
    x64_jcc(a, CC_E, vdso_done);
    x64_cmp_ri(a, true, RAX, 33);
    x64_jcc(a, CC_E, have_ehdr);
    x64_sub_ri(a, true, RCX, 1);
    x64_jcc(a, CC_NE, aux_loop);
    x64_jmp(a, vdso_done);

    // Validate Elf64_Ehdr at RDX (ehdr).
    x64_bind(a, have_ehdr);
    x64_test_rr(a, true, RDX, RDX);
    x64_jcc(a, CC_E, vdso_done);
    // Require a page-aligned ehdr whose 4 KiB bootstrap page [ehdr, ehdr+4096) does not wrap.
    x64_test_ri(a, false, RDX, 4095);
    x64_jcc(a, CC_NE, vdso_done);
    x64_mov_rr(a, true, RAX, RDX);
    x64_add_ri(a, true, RAX, 4096);
    x64_jcc(a, CC_B, vdso_done);
    x64_mov_mr(a, true, RSP, 0, RDX);    // ehdr
    x64_mov_rm(a, false, RAX, RDX, 0);
    x64_cmp_ri(a, false, RAX, 0x464c457f); // "\x7fELF"
    x64_jcc(a, CC_NE, vdso_done);
    x64_load_disp8_zx(a, RAX, RDX, 4);
    x64_cmp_ri(a, false, RAX, 2);        // ELFCLASS64
    x64_jcc(a, CC_NE, vdso_done);
    x64_load_disp8_zx(a, RAX, RDX, 5);
    x64_cmp_ri(a, false, RAX, 1);        // ELFDATA2LSB
    x64_jcc(a, CC_NE, vdso_done);
    x64_load_disp16_zx(a, RAX, RDX, 54);
    x64_cmp_ri(a, false, RAX, 56);       // e_phentsize == 56
    x64_jcc(a, CC_NE, vdso_done);
    x64_mov_rm(a, true, RSI, RDX, 32);   // e_phoff
    x64_cmp_ri(a, true, RSI, 64);
    x64_jcc(a, CC_B, vdso_done);
    x64_cmp_ri(a, true, RSI, 4096);
    x64_jcc(a, CC_AE, vdso_done);
    x64_load_disp16_zx(a, RCX, RDX, 56); // e_phnum
    x64_cmp_ri(a, false, RCX, 1);
    x64_jcc(a, CC_B, vdso_done);
    x64_cmp_ri(a, false, RCX, 32);
    x64_jcc(a, CC_A, vdso_done);
    // Bound the full program-header table [e_phoff, e_phoff + e_phnum * 56) inside
    // the 4 KiB bootstrap page before walking it, and save ph_end_off for PT_LOAD validation.
    x64_mov_rr(a, true, R8, RCX);
    x64_shift_imm(a, true, 4, R8, 3);    // e_phnum * 8
    x64_sub_rr(a, true, R8, RCX);        // e_phnum * 7
    x64_shift_imm(a, true, 4, R8, 3);    // e_phnum * 56 (56..1792)
    x64_add_rr(a, true, R8, RSI);        // ph_end_off = e_phoff + e_phnum * 56
    x64_cmp_ri(a, true, R8, 4096);
    x64_jcc(a, CC_A, vdso_done);
    x64_mov_mr(a, true, RSP, 88, R8);    // ph_end_off
    x64_add_rr(a, true, RSI, RDX);       // ph = ehdr + e_phoff

    // Scan program headers for PT_LOAD(p_offset==0) and PT_DYNAMIC.
    x64_bind(a, ph_loop);
    x64_mov_rm(a, false, RAX, RSI, 0);   // p_type
    x64_cmp_ri(a, false, RAX, 1);        // PT_LOAD
    x64_jcc(a, CC_NE, ph_chk_dyn);
    x64_mov_rm(a, true, RAX, RSI, 8);    // p_offset
    x64_test_rr(a, true, RAX, RAX);
    x64_jcc(a, CC_NE, ph_next);
    x64_mov_rm(a, true, R8, RSI, 32);    // p_filesz
    x64_cmp_ri(a, true, R8, 64);
    x64_jcc(a, CC_B, vdso_done);
    x64_cmp_ri(a, true, R8, 1048576);
    x64_jcc(a, CC_A, vdso_done);
    x64_mov_rm(a, true, RAX, RSI, 40);   // p_memsz
    x64_cmp_rr(a, true, RAX, R8);        // require p_memsz >= p_filesz
    x64_jcc(a, CC_B, vdso_done);
    x64_mov_rm(a, true, RAX, RSP, 0);    // ehdr
    x64_mov_rr(a, true, R9, RAX);
    x64_add_rr(a, true, R9, R8);         // load_end = ehdr + p_filesz
    x64_jcc(a, CC_B, vdso_done);         // overflow check
    x64_mov_rm(a, true, R10, RSI, 16);   // p_vaddr
    x64_sub_rr(a, true, RAX, R10);       // load_bias = ehdr - p_vaddr
    x64_mov_mr(a, true, RSP, 8, RAX);
    x64_mov_mr(a, true, RSP, 16, R9);
    x64_mov_ri32(a, RAX, 1);
    x64_mov_mr(a, true, RSP, 80, RAX);   // have_load = 1
    x64_jmp(a, ph_next);

    x64_bind(a, ph_chk_dyn);
    x64_cmp_ri(a, false, RAX, 2);        // PT_DYNAMIC
    x64_jcc(a, CC_NE, ph_next);
    x64_mov_rm(a, true, RAX, RSI, 16);   // p_vaddr
    x64_mov_rm(a, true, R8, RSI, 32);    // p_filesz
    x64_cmp_ri(a, true, R8, 16);
    x64_jcc(a, CC_B, vdso_done);
    x64_cmp_ri(a, true, R8, 65536);
    x64_jcc(a, CC_A, vdso_done);
    x64_mov_mr(a, true, RSP, 24, RAX);
    x64_mov_mr(a, true, RSP, 32, R8);

    x64_bind(a, ph_next);
    x64_add_ri(a, true, RSI, 56);
    x64_sub_ri(a, true, RCX, 1);
    x64_jcc(a, CC_NE, ph_loop);

    // Verify PT_LOAD + PT_DYNAMIC found, program-header table lies within [ehdr, load_end],
    // and dyn range lies within [ehdr, load_end].
    x64_mov_rm(a, true, RAX, RSP, 80);
    x64_test_rr(a, true, RAX, RAX);
    x64_jcc(a, CC_E, vdso_done);
    x64_mov_rm(a, true, R12, RSP, 0);    // R12 = ehdr
    x64_mov_rm(a, true, RBP, RSP, 8);    // RBP = load_bias
    x64_mov_rm(a, true, R13, RSP, 16);   // R13 = load_end
    x64_mov_rm(a, true, RAX, RSP, 88);   // ph_end_off (<= 4096)
    x64_add_rr(a, true, RAX, R12);       // ph_end = ehdr + ph_end_off
    x64_cmp_rr(a, true, RAX, R13);
    x64_jcc(a, CC_A, vdso_done);
    x64_mov_rm(a, true, RSI, RSP, 24);   // dyn_vaddr
    x64_mov_rm(a, true, RDX, RSP, 32);   // dyn_filesz
    x64_test_rr(a, true, RDX, RDX);
    x64_jcc(a, CC_E, vdso_done);
    x64_add_rr(a, true, RSI, RBP);       // dyn = dyn_vaddr + load_bias
    x64_cmp_rr(a, true, RSI, R12);
    x64_jcc(a, CC_B, vdso_done);
    x64_cmp_rr(a, true, RSI, R13);
    x64_jcc(a, CC_AE, vdso_done);
    x64_mov_rr(a, true, RAX, R13);
    x64_sub_rr(a, true, RAX, RSI);
    x64_cmp_rr(a, true, RAX, RDX);
    x64_jcc(a, CC_B, vdso_done);

    // Scan PT_DYNAMIC entries (capped at 128).
    x64_mov_rr(a, true, RCX, RDX);
    x64_shift_imm(a, true, 5, RCX, 4);   // dyn_filesz / 16
    x64_cmp_ri(a, true, RCX, 128);
    let dyn_cap_ok = x64_new_label(a);
    x64_jcc(a, CC_BE, dyn_cap_ok);
    x64_mov_ri32(a, RCX, 128);
    x64_bind(a, dyn_cap_ok);

    x64_bind(a, dyn_loop);
    x64_mov_rm(a, true, RAX, RSI, 0);    // d_tag
    x64_mov_rm(a, true, RDX, RSI, 8);    // d_val
    x64_test_rr(a, true, RAX, RAX);
    x64_jcc(a, CC_E, dyn_done);
    let not_hash = x64_new_label(a);
    let not_strtab = x64_new_label(a);
    let not_symtab = x64_new_label(a);
    let not_strsz = x64_new_label(a);
    x64_cmp_ri(a, true, RAX, 4);         // DT_HASH
    x64_jcc(a, CC_NE, not_hash);
    x64_mov_mr(a, true, RSP, 40, RDX);
    x64_jmp(a, dyn_next);
    x64_bind(a, not_hash);
    x64_cmp_ri(a, true, RAX, 5);         // DT_STRTAB
    x64_jcc(a, CC_NE, not_strtab);
    x64_mov_mr(a, true, RSP, 48, RDX);
    x64_jmp(a, dyn_next);
    x64_bind(a, not_strtab);
    x64_cmp_ri(a, true, RAX, 6);         // DT_SYMTAB
    x64_jcc(a, CC_NE, not_symtab);
    x64_mov_mr(a, true, RSP, 56, RDX);
    x64_jmp(a, dyn_next);
    x64_bind(a, not_symtab);
    x64_cmp_ri(a, true, RAX, 10);        // DT_STRSZ
    x64_jcc(a, CC_NE, not_strsz);
    x64_mov_mr(a, true, RSP, 64, RDX);
    x64_jmp(a, dyn_next);
    x64_bind(a, not_strsz);
    x64_cmp_ri(a, true, RAX, 11);        // DT_SYMENT
    x64_jcc(a, CC_NE, dyn_next);
    x64_mov_mr(a, true, RSP, 72, RDX);

    x64_bind(a, dyn_next);
    x64_add_ri(a, true, RSI, 16);
    x64_sub_ri(a, true, RCX, 1);
    x64_jcc(a, CC_NE, dyn_loop);

    // Validate DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT == 24.
    x64_bind(a, dyn_done);
    x64_mov_rm(a, true, RAX, RSP, 72);
    x64_cmp_ri(a, true, RAX, 24);
    x64_jcc(a, CC_NE, vdso_done);
    x64_mov_rm(a, true, R11, RSP, 64);   // R11 = strsz
    x64_cmp_ri(a, true, R11, 21);
    x64_jcc(a, CC_B, vdso_done);
    x64_cmp_ri(a, true, R11, 65536);
    x64_jcc(a, CC_A, vdso_done);
    x64_mov_rm(a, true, R8, RSP, 40);    // hash_vaddr
    x64_mov_rm(a, true, R9, RSP, 48);    // strtab_vaddr
    x64_mov_rm(a, true, R10, RSP, 56);   // symtab_vaddr
    x64_test_rr(a, true, R8, R8);
    x64_jcc(a, CC_E, vdso_done);
    x64_test_rr(a, true, R9, R9);
    x64_jcc(a, CC_E, vdso_done);
    x64_test_rr(a, true, R10, R10);
    x64_jcc(a, CC_E, vdso_done);
    x64_add_rr(a, true, R8, RBP);        // R8 = hash_addr
    x64_add_rr(a, true, R9, RBP);        // R9 = strtab_addr
    x64_add_rr(a, true, R10, RBP);       // R10 = symtab_addr
    // Overflow-safe bounds checks against [ehdr=R12, load_end=R13].
    x64_cmp_rr(a, true, R8, R12);  x64_jcc(a, CC_B, vdso_done);
    x64_cmp_rr(a, true, R8, R13);  x64_jcc(a, CC_AE, vdso_done);
    x64_mov_rr(a, true, RAX, R13); x64_sub_rr(a, true, RAX, R8);
    x64_cmp_ri(a, true, RAX, 8);   x64_jcc(a, CC_B, vdso_done);
    x64_cmp_rr(a, true, R9, R12);  x64_jcc(a, CC_B, vdso_done);
    x64_cmp_rr(a, true, R9, R13);  x64_jcc(a, CC_AE, vdso_done);
    x64_mov_rr(a, true, RAX, R13); x64_sub_rr(a, true, RAX, R9);
    x64_cmp_rr(a, true, RAX, R11); x64_jcc(a, CC_B, vdso_done);
    x64_cmp_rr(a, true, R10, R12); x64_jcc(a, CC_B, vdso_done);
    x64_cmp_rr(a, true, R10, R13); x64_jcc(a, CC_AE, vdso_done);
    x64_mov_rm(a, false, RCX, R8, 4);    // nchain = *(u32*)(hash_addr + 4)
    x64_cmp_ri(a, false, RCX, 1);  x64_jcc(a, CC_B, vdso_done);
    x64_cmp_ri(a, false, RCX, 256); x64_jcc(a, CC_A, vdso_done);
    x64_mov_rr(a, true, RAX, RCX);
    x64_mov_ri32(a, RDX, 24);
    x64_imul_rr(a, true, RAX, RDX);      // nchain * 24 <= 6144
    x64_mov_rr(a, true, RDX, R13);
    x64_sub_rr(a, true, RDX, R10);
    x64_cmp_rr(a, true, RDX, RAX);
    x64_jcc(a, CC_B, vdso_done);

    // Search symtab[0..nchain-1] for "__vdso_clock_gettime\0" (21 bytes).
    x64_mov_rr(a, true, RSI, R10);
    x64_bind(a, sym_loop);
    x64_load_disp16_zx(a, RAX, RSI, 6);  // st_shndx
    x64_test_rr(a, false, RAX, RAX);
    x64_jcc(a, CC_E, sym_next);
    x64_mov_rm(a, true, RDX, RSI, 8);    // st_value
    x64_test_rr(a, true, RDX, RDX);
    x64_jcc(a, CC_E, sym_next);
    x64_mov_rm(a, false, RAX, RSI, 0);   // st_name (u32 zero-extended)
    x64_lea_disp(a, RDI, RAX, 21);
    x64_cmp_rr(a, true, RDI, R11);       // st_name + 21 <= strsz
    x64_jcc(a, CC_A, sym_next);
    x64_add_rr(a, true, RAX, R9);        // name ptr = strtab_addr + st_name
    x64_mov_rm(a, true, RDI, RAX, 0);
    x64_mov_ri64(a, RBX, 0x635f6f7364765f5f); // "__vdso_c"
    x64_cmp_rr(a, true, RDI, RBX);
    x64_jcc(a, CC_NE, sym_next);
    x64_mov_rm(a, true, RDI, RAX, 8);
    x64_mov_ri64(a, RBX, 0x7465675f6b636f6c); // "lock_get"
    x64_cmp_rr(a, true, RDI, RBX);
    x64_jcc(a, CC_NE, sym_next);
    x64_mov_rm(a, false, RDI, RAX, 16);
    x64_cmp_ri(a, false, RDI, 0x656d6974);    // "time"
    x64_jcc(a, CC_NE, sym_next);
    x64_load_disp8_zx(a, RDI, RAX, 20);
    x64_test_rr(a, false, RDI, RDI);          // '\0'
    x64_jcc(a, CC_NE, sym_next);
    // Found! Verify target fn_addr = st_value + load_bias lies in [ehdr, load_end).
    x64_add_rr(a, true, RDX, RBP);
    x64_cmp_rr(a, true, RDX, R12);
    x64_jcc(a, CC_B, vdso_done);
    x64_cmp_rr(a, true, RDX, R13);
    x64_jcc(a, CC_AE, vdso_done);
    x64_mov_mr(a, true, R15, GL_HTTPS_VDSO, RDX);
    x64_jmp(a, vdso_done);

    x64_bind(a, sym_next);
    x64_add_ri(a, true, RSI, 24);
    x64_sub_ri(a, true, RCX, 1);
    x64_jcc(a, CC_NE, sym_loop);

    x64_bind(a, vdso_done);
    x64_add_ri(a, true, RSP, 96);

    x64_xor_rr(a, false, RAX, RAX);
    a.code.append([0x0f, 0xa2]); // cpuid leaf 0 -> max leaf in EAX
    x64_mov_rr(a, false, R8, RAX);
    x64_cmp_ri(a, false, R8, 1);
    x64_jcc(a, CC_B, done);
    x64_mov_ri32(a, RAX, 1);
    a.code.append([0x0f, 0xa2]); // cpuid leaf 1 -> ECX
    x64_mov_rr(a, false, R9, RCX);
    // Require AES-NI (bit 25) + SSSE3 (bit 9) + PCLMULQDQ (bit 1) = 0x02000202
    x64_mov_rr(a, false, RAX, R9);
    x64_alu_ri(a, false, 4, RAX, 0x02000202);
    x64_cmp_ri(a, false, RAX, 0x02000202);
    x64_jcc(a, CC_NE, chk_leaf7);
    x64_mov_rm(a, true, RAX, R15, GL_FEATURES);
    x64_alu_ri(a, true, 1, RAX, 4); // bit 2: AES-NI + PCLMULQDQ + SSSE3
    x64_mov_mr(a, true, R15, GL_FEATURES, RAX);
    // Also check AVX (bit 28) + OSXSAVE (bit 27) + XCR0[2:1]==11 for VEX AES-GCM.
    x64_mov_rr(a, false, RAX, R9);
    x64_alu_ri(a, false, 4, RAX, 0x18000000);
    x64_cmp_ri(a, false, RAX, 0x18000000);
    x64_jcc(a, CC_NE, chk_leaf7);
    x64_xor_rr(a, false, RCX, RCX);
    a.code.append([0x0f, 0x01, 0xd0]); // xgetbv(0) -> EAX
    x64_alu_ri(a, false, 4, RAX, 6);
    x64_cmp_ri(a, false, RAX, 6);
    x64_jcc(a, CC_NE, chk_leaf7);
    x64_mov_rm(a, true, RAX, R15, GL_FEATURES);
    x64_alu_ri(a, true, 1, RAX, 32); // bit 5: AVX + AES-NI + PCLMULQDQ + SSSE3
    x64_mov_mr(a, true, R15, GL_FEATURES, RAX);

    x64_bind(a, chk_leaf7);
    x64_cmp_ri(a, false, R8, 7);
    x64_jcc(a, CC_B, done);
    x64_mov_ri32(a, RAX, 7);
    x64_xor_rr(a, false, RCX, RCX);
    a.code.append([0x0f, 0xa2]); // cpuid leaf 7, subleaf 0 -> EBX
    x64_test_ri(a, false, R9, 0x200); // SSSE3
    x64_jcc(a, CC_E, chk_bmi2);
    x64_test_ri(a, false, RBX, 0x20000000); // SHA-NI (bit 29)
    x64_jcc(a, CC_E, chk_bmi2);
    x64_mov_rm(a, true, RAX, R15, GL_FEATURES);
    x64_alu_ri(a, true, 1, RAX, 8); // bit 3: SHA-NI + SSSE3
    x64_mov_mr(a, true, R15, GL_FEATURES, RAX);

    x64_bind(a, chk_bmi2);
    // Require BMI2 (bit 8) + ADX (bit 19) = 0x00080100
    x64_mov_rr(a, false, RAX, RBX);
    x64_alu_ri(a, false, 4, RAX, 0x00080100);
    x64_cmp_ri(a, false, RAX, 0x00080100);
    x64_jcc(a, CC_NE, done);
    x64_mov_rm(a, true, RAX, R15, GL_FEATURES);
    x64_alu_ri(a, true, 1, RAX, 16); // bit 4: BMI2 + ADX
    x64_mov_mr(a, true, R15, GL_FEATURES, RAX);

    x64_bind(a, done);
    // Pre-allocate and pre-fault the per-worker 64 KiB anonymous scratch buffer
    // for dd_file_equal at startup so warm requests never pay minor page faults
    // on their first full-file check while keeping the buffer L2-cache/DTLB hot.
    // Leave GL_HTTPS_SCRATCH = 0 on failure so dd_file_equal still retries lazily and
    // propagates -errno if called.
    let no_premap = x64_new_label(a);
    let touch_loop = x64_new_label(a);
    x64_xor_rr(a, false, RDI, RDI);               // addr = NULL
    x64_mov_ri32(a, RSI, 65536);                  // len = 64 KiB
    x64_mov_ri32(a, RDX, 3);                      // PROT_READ | PROT_WRITE
    x64_mov_ri32(a, R10, 0x22);                   // MAP_PRIVATE | MAP_ANONYMOUS
    x64_mov_ri64(a, R8, 0xffffffffffffffff);      // fd = -1
    x64_xor_rr(a, false, R9, R9);                 // offset = 0
    x64_mov_ri32(a, RAX, 9);                      // SYS_mmap
    x64_syscall(a);
    x64_cmp_ri(a, true, RAX, -4095);
    x64_jcc(a, CC_AE, no_premap);
    x64_mov_mr(a, true, R15, GL_HTTPS_SCRATCH, RAX);
    x64_mov_rr(a, true, RDI, RAX);
    x64_mov_ri32(a, RCX, 16);                     // 16 * 4096 = 64 KiB
    x64_xor_rr(a, false, RAX, RAX);
    x64_bind(a, touch_loop);
    x64_store_disp8(a, RDI, 0, RAX);
    x64_add_ri(a, true, RDI, 4096);
    x64_sub_ri(a, true, RCX, 1);
    x64_jcc(a, CC_NE, touch_loop);
    x64_bind(a, no_premap);
    x64_pop(a, R13);
    x64_pop(a, R12);
    x64_pop(a, R11);
    x64_pop(a, R10);
    x64_pop(a, R9);
    x64_pop(a, R8);
    x64_pop(a, RSI);
    x64_pop(a, RDI);
    x64_pop(a, RBP);
    x64_pop(a, RBX);
}

// mulx hi, lo, [base + disp] -> hi:lo = RDX * [base + disp], flags unchanged (BMI2)
fn dd_mulx_rm(a: X64Asm&, hi: u8, lo: u8, base: u8, disp: i32) {
    let b1: u8 = (if (hi & 8) == 0 { 0x80 } else { 0 }) | 0x40
        | (if (base & 8) == 0 { 0x20 } else { 0 }) | 0x02;
    let b2: u8 = 0x80 | (((~lo) & 15) << 3) | 0x03;
    a.code.append([0xc4, b1, b2, 0xf6]);
    x64_modrm_disp(a, hi, base, disp);
}

// mulx hi, lo, src -> hi:lo = RDX * src, flags unchanged (BMI2)
fn dd_mulx_rr(a: X64Asm&, hi: u8, lo: u8, src: u8) {
    let b1: u8 = (if (hi & 8) == 0 { 0x80 } else { 0 }) | 0x40
        | (if (src & 8) == 0 { 0x20 } else { 0 }) | 0x02;
    let b2: u8 = 0x80 | (((~lo) & 15) << 3) | 0x03;
    a.code.append([0xc4, b1, b2, 0xf6]);
    x64_modrm_reg(a, hi, src);
}

// adcx dst, src -> dst += src + CF, preserves OF (ADX)
fn dd_adcx_rr(a: X64Asm&, dst: u8, src: u8) {
    a.code.push(0x66);
    x64_rex(a, true, dst, 0, src);
    a.code.append([0x0f, 0x38, 0xf6]);
    x64_modrm_reg(a, dst, src);
}

// adox dst, src -> dst += src + OF, preserves CF (ADX)
fn dd_adox_rr(a: X64Asm&, dst: u8, src: u8) {
    a.code.push(0xf3);
    x64_rex(a, true, dst, 0, src);
    a.code.append([0x0f, 0x38, 0xf6]);
    x64_modrm_reg(a, dst, src);
}

// mul qword [base + disp] -> RDX:RAX = RAX * [base + disp]
fn dd_mul_rm(a: X64Asm&, base: u8, disp: i32) {
    x64_rex(a, true, 0, 0, base);
    a.code.push(0xf7);
    x64_modrm_disp(a, 4, base, disp);
}

// cmovcc r64, r64 (op2: 0x43=cmovae, 0x45=cmovne)
fn dd_cmov64(a: X64Asm&, op2: u8, dst: u8, src: u8) {
    x64_rex(a, true, dst, 0, src);
    a.code.append([0x0f, op2]);
    x64_modrm_reg(a, dst, src);
}

// mul r64 -> RDX:RAX = RAX * r64
fn dd_mul_rr(a: X64Asm&, reg: u8) {
    x64_rex(a, true, 0, 0, reg);
    a.code.push(0xf7);
    a.code.push((0xe0 | (reg & 7)) as! u8);
}

// 3-byte VEX (W=0) register-register emitter: m in {1=0F,2=0F38,3=0F3A}, pp in {0,1=66,2=F3,3=F2}.
fn dd_vex_rr(a: X64Asm&, l256: bool, m: u8, pp: u8, op: u8, dst: u8, src1: u8, src2: u8) {
    let b1: u8 = (if (dst & 8) == 0 { 0x80 } else { 0 }) | 0x40
        | (if (src2 & 8) == 0 { 0x20 } else { 0 }) | (m & 31);
    let b2: u8 = (((~src1) & 15) << 3) | (if l256 { 4 } else { 0 }) | (pp & 3);
    a.code.append([0xc4, b1, b2, op]);
    x64_modrm_reg(a, dst, src2);
}

fn dd_vex_rr_imm(a: X64Asm&, l256: bool, m: u8, pp: u8, op: u8, dst: u8, src1: u8, src2: u8, imm: u8) {
    dd_vex_rr(a, l256, m, pp, op, dst, src1, src2);
    a.code.push(imm);
}

fn dd_vex_rm(a: X64Asm&, l256: bool, m: u8, pp: u8, op: u8, dst: u8, src1: u8, base: u8, disp: i32) {
    let b1: u8 = (if (dst & 8) == 0 { 0x80 } else { 0 }) | 0x40
        | (if (base & 8) == 0 { 0x20 } else { 0 }) | (m & 31);
    let b2: u8 = (((~src1) & 15) << 3) | (if l256 { 4 } else { 0 }) | (pp & 3);
    a.code.append([0xc4, b1, b2, op]);
    x64_modrm_disp(a, dst, base, disp);
}

fn dd_vex_rm_imm(a: X64Asm&, l256: bool, m: u8, pp: u8, op: u8, dst: u8, src1: u8, base: u8, disp: i32, imm: u8) {
    dd_vex_rm(a, l256, m, pp, op, dst, src1, base, disp);
    a.code.push(imm);
}

// VEX 128-bit vmovdqu xmm, [rip + ro_off]
fn dd_vmovdqu_rip(a: X64Asm&, xmm: u8, ro_off: i64) {
    let b1: u8 = (if (xmm & 8) == 0 { 0x80 } else { 0 }) | 0x61;
    a.code.append([0xc4, b1, 0x7a, 0x6f, (((xmm & 7) << 3) | 5) as! u8]);
    a.fixups.push(X64Fixup { pos: a.code.len, label: ro_off, kind: 2 });
    binary::write_i32le(a.code, 0);
}

// VEX.256.66.0F3A.W1 00 /r ib: vpermq dst, src, imm
fn dd_vpermq_rr(a: X64Asm&, dst: u8, src: u8, imm: u8) {
    let b1: u8 = (if (dst & 8) == 0 { 0x80 } else { 0 }) | 0x40
        | (if (src & 8) == 0 { 0x20 } else { 0 }) | 0x03;
    a.code.append([0xc4, b1, 0xfd, 0x00]);
    x64_modrm_reg(a, dst, src);
    a.code.push(imm);
}

// VEX.LZ.F2.0F3A.W1 F0 /r ib: rorx dst, src, imm (BMI2, flags unchanged)
fn dd_rorx64(a: X64Asm&, dst: u8, src: u8, imm: u8) {
    let b1: u8 = (if (dst & 8) == 0 { 0x80 } else { 0 }) | 0x40
        | (if (src & 8) == 0 { 0x20 } else { 0 }) | 0x03;
    a.code.append([0xc4, b1, 0xfb, 0xf0]);
    x64_modrm_reg(a, dst, src);
    a.code.push(imm);
}

// VEX.128.66.0F.W1 7E /r: vmovq r64, xmm
fn dd_vmovq_r64_xmm(a: X64Asm&, r64: u8, xmm: u8) {
    let b1: u8 = (if (xmm & 8) == 0 { 0x80 } else { 0 }) | 0x40
        | (if (r64 & 8) == 0 { 0x20 } else { 0 }) | 0x01;
    a.code.append([0xc4, b1, 0xf9, 0x7e]);
    x64_modrm_reg(a, xmm, r64);
}

// VEX.128.66.0F3A.W1 16 /r ib: vpextrq r64, xmm, imm
fn dd_vpextrq_r64_xmm(a: X64Asm&, r64: u8, xmm: u8, imm: u8) {
    let b1: u8 = (if (xmm & 8) == 0 { 0x80 } else { 0 }) | 0x40
        | (if (r64 & 8) == 0 { 0x20 } else { 0 }) | 0x03;
    a.code.append([0xc4, b1, 0xf9, 0x16]);
    x64_modrm_reg(a, xmm, r64);
    a.code.push(imm);
}

// One SHA-512 round using BMI2 rorx. Entry: RAX = W[r] + K[r]; preserves RDI = &K[base].
fn dd_emit_sha512_round_bmi2(a: X64Asm&, ra: u8, rb: u8, rc: u8, rd: u8, re: u8, rf: u8, rg: u8, rh: u8) {
    x64_add_rr(a, true, RAX, rh);
    dd_rorx64(a, RCX, re, 14);
    dd_rorx64(a, RDX, re, 18);
    dd_rorx64(a, RSI, re, 41);
    x64_xor_rr(a, true, RCX, RDX);
    x64_xor_rr(a, true, RCX, RSI);
    x64_add_rr(a, true, RAX, RCX);
    x64_mov_rr(a, true, RCX, rf);
    x64_xor_rr(a, true, RCX, rg);
    x64_alu_rr(a, true, 0x21, RCX, re);
    x64_xor_rr(a, true, RCX, rg);
    x64_add_rr(a, true, RAX, RCX);
    x64_add_rr(a, true, rd, RAX);
    dd_rorx64(a, RCX, ra, 28);
    dd_rorx64(a, RDX, ra, 34);
    dd_rorx64(a, RSI, ra, 39);
    x64_xor_rr(a, true, RCX, RDX);
    x64_xor_rr(a, true, RCX, RSI);
    x64_mov_rr(a, true, RDX, ra);
    x64_or_rr(a, true, RDX, rb);
    x64_alu_rr(a, true, 0x21, RDX, rc);
    x64_mov_rr(a, true, RSI, ra);
    x64_alu_rr(a, true, 0x21, RSI, rb);
    x64_or_rr(a, true, RDX, RSI);
    x64_add_rr(a, true, RAX, RCX);
    x64_add_rr(a, true, RAX, RDX);
    x64_mov_rr(a, true, rh, RAX);
}

// Update rolling 2-word AVX SHA-512 schedule slot XMM[k] = (W[t], W[t+1]) in place
// from XMM0..XMM7 using XMM8..XMM11 as scratch.
fn dd_emit_sha512_sched_pair_avx(a: X64Asm&, k: i64) {
    let xk: u8 = (k & 7) as! u8;
    let xk1: u8 = ((k + 1) & 7) as! u8;
    let xk4: u8 = ((k + 4) & 7) as! u8;
    let xk5: u8 = ((k + 5) & 7) as! u8;
    let xk7: u8 = ((k + 7) & 7) as! u8;
    // XMM8 = (W[t-15], W[t-14]), XMM9 = (W[t-7], W[t-6])
    dd_vex_rr_imm(a, false, 3, 1, 0x0f, 8, xk1, xk, 8);      // vpalignr xmm8, xk1, xk, 8
    dd_vex_rr_imm(a, false, 3, 1, 0x0f, 9, xk5, xk4, 8);     // vpalignr xmm9, xk5, xk4, 8
    dd_vex_rr(a, false, 1, 1, 0xd4, xk, xk, 9);              // vpaddq xk, xk, xmm9
    // s0(XMM8) = ror(1) ^ ror(8) ^ shr(7)
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 2, 10, 8, 1);        // vpsrlq xmm10, xmm8, 1
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 6, 11, 8, 63);       // vpsllq xmm11, xmm8, 63
    dd_vex_rr(a, false, 1, 1, 0xef, 10, 10, 11);             // vpxor xmm10, xmm10, xmm11
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 2, 11, 8, 8);        // vpsrlq xmm11, xmm8, 8
    dd_vex_rr(a, false, 1, 1, 0xef, 10, 10, 11);             // vpxor xmm10, xmm10, xmm11
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 6, 11, 8, 56);       // vpsllq xmm11, xmm8, 56
    dd_vex_rr(a, false, 1, 1, 0xef, 10, 10, 11);             // vpxor xmm10, xmm10, xmm11
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 2, 8, 8, 7);         // vpsrlq xmm8, xmm8, 7
    dd_vex_rr(a, false, 1, 1, 0xef, 10, 10, 8);              // vpxor xmm10, xmm10, xmm8
    dd_vex_rr(a, false, 1, 1, 0xd4, xk, xk, 10);             // vpaddq xk, xk, xmm10
    // s1(XMM[k+7]) = ror(19) ^ ror(61) ^ shr(6)
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 2, 10, xk7, 19);     // vpsrlq xmm10, xk7, 19
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 6, 11, xk7, 45);     // vpsllq xmm11, xk7, 45
    dd_vex_rr(a, false, 1, 1, 0xef, 10, 10, 11);             // vpxor xmm10, xmm10, xmm11
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 2, 11, xk7, 61);     // vpsrlq xmm11, xk7, 61
    dd_vex_rr(a, false, 1, 1, 0xef, 10, 10, 11);             // vpxor xmm10, xmm10, xmm11
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 6, 11, xk7, 3);      // vpsllq xmm11, xk7, 3
    dd_vex_rr(a, false, 1, 1, 0xef, 10, 10, 11);             // vpxor xmm10, xmm10, xmm11
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 2, 8, xk7, 6);       // vpsrlq xmm8, xk7, 6
    dd_vex_rr(a, false, 1, 1, 0xef, 10, 10, 8);              // vpxor xmm10, xmm10, xmm8
    dd_vex_rr(a, false, 1, 1, 0xd4, xk, xk, 10);             // vpaddq xk, xk, xmm10
}

// AVX2 8x32-bit constant-time ML-KEM conditional subtract: r_ymm -= (r_ymm >= q ? q : 0).
fn dd_emit_mlkem_csub_avx2(a: X64Asm&, r_ymm: u8, q_ymm: u8, t1: u8) {
    dd_vex_rr(a, true, 1, 1, 0xfa, r_ymm, r_ymm, q_ymm);     // vpsubd r, r, q
    dd_vex_rr_imm(a, true, 1, 1, 0x72, 4, t1, r_ymm, 31);    // vpsrad t1, r, 31
    dd_vex_rr(a, true, 1, 1, 0xdb, t1, t1, q_ymm);           // vpand t1, t1, q
    dd_vex_rr(a, true, 1, 1, 0xfe, r_ymm, r_ymm, t1);        // vpaddd r, r, t1
}

// AVX2 8x32-bit exact Barrett reduction: x_ymm = x_ymm mod 3329 (matches scalar mlkem_reduce).
fn dd_emit_mlkem_reduce_avx2(a: X64Asm&, x_ymm: u8, q_ymm: u8, mu_ymm: u8, t1: u8, t2: u8) {
    dd_vex_rr(a, true, 1, 1, 0xf4, t1, x_ymm, mu_ymm);       // even lanes: x * mu
    dd_vex_rr_imm(a, true, 1, 1, 0x73, 2, t1, t1, 32);       // vpsrlq t1, t1, 32 -> lo dwords
    dd_vex_rr_imm(a, true, 1, 1, 0x73, 2, t2, x_ymm, 32);    // odd lanes shifted down
    dd_vex_rr(a, true, 1, 1, 0xf4, t2, t2, mu_ymm);          // odd lanes: x * mu (hi dwords = q)
    dd_vex_rr_imm(a, true, 3, 1, 0x02, t1, t1, t2, 0xaa);    // vpblendd t1, t1, t2, 0xaa
    dd_vex_rr(a, true, 2, 1, 0x40, t1, t1, q_ymm);           // vpmulld t1, t1, q
    dd_vex_rr(a, true, 1, 1, 0xfa, x_ymm, x_ymm, t1);        // vpsubd x, x, t1
    dd_emit_mlkem_csub_avx2(a, x_ymm, q_ymm, t1);
}

// Single-block reflected GF(2^128) multiply: y_xmm = y_xmm * h_xmm mod poly_xmm.
// Clobbers t1..t4.
fn dd_emit_ghash_mul1(a: X64Asm&, y_xmm: u8, h_xmm: u8, poly_xmm: u8,
                      t1: u8, t2: u8, t3: u8, t4: u8) {
    x64_sse_op(a, 0x66, 0x6f, t1, y_xmm);
    x64_sse3a_op_imm(a, 0x44, t1, h_xmm, 0x00);  // lo = y0 * h0
    x64_sse_op(a, 0x66, 0x6f, t2, y_xmm);
    x64_sse3a_op_imm(a, 0x44, t2, h_xmm, 0x11);  // hi = y1 * h1
    x64_pshufd(a, t3, y_xmm, 0x4e);
    x64_sse_op(a, 0x66, 0xef, t3, y_xmm);        // y0 ^ y1
    x64_pshufd(a, t4, h_xmm, 0x4e);
    x64_sse_op(a, 0x66, 0xef, t4, h_xmm);        // h0 ^ h1
    x64_sse3a_op_imm(a, 0x44, t3, t4, 0x00);     // (y0^y1)*(h0^h1)
    x64_sse_op(a, 0x66, 0xef, t3, t1);
    x64_sse_op(a, 0x66, 0xef, t3, t2);           // mid
    x64_sse_op(a, 0x66, 0x6f, t4, t3);
    x64_sse_shift_imm(a, 0x73, 7, t4, 8);        // pslldq t4, 8
    x64_sse_op(a, 0x66, 0xef, t1, t4);           // x_lo
    x64_sse_shift_imm(a, 0x73, 3, t3, 8);        // psrldq t3, 8
    x64_sse_op(a, 0x66, 0xef, t2, t3);           // x_hi
    // Two-step 64-bit Montgomery reduction with poly_xmm.hi64 = 0xc200..00
    x64_sse_op(a, 0x66, 0x6f, t3, t1);
    x64_sse3a_op_imm(a, 0x44, t3, poly_xmm, 0x10);
    x64_pshufd(a, t1, t1, 0x4e);
    x64_sse_op(a, 0x66, 0xef, t1, t3);
    x64_sse_op(a, 0x66, 0x6f, t3, t1);
    x64_sse3a_op_imm(a, 0x44, t3, poly_xmm, 0x10);
    x64_pshufd(a, t1, t1, 0x4e);
    x64_sse_op(a, 0x66, 0xef, t1, t3);
    x64_sse_op(a, 0x66, 0x6f, y_xmm, t1);
    x64_sse_op(a, 0x66, 0xef, y_xmm, t2);
}

// Encrypt one 128-bit block in blk_xmm using round keys at [R8] and rounds in R9.
// Clobbers RAX, RDX, tmp_xmm.
fn dd_emit_aes_block(a: X64Asm&, blk_xmm: u8, tmp_xmm: u8) {
    let rloop = x64_new_label(a);
    x64_movdqu_rm(a, tmp_xmm, R8, 0);
    x64_sse_op(a, 0x66, 0xef, blk_xmm, tmp_xmm); // pxor blk, rk[0]
    x64_lea_disp(a, RAX, R8, 16);
    x64_lea_disp(a, RDX, R9, -1);
    x64_bind(a, rloop);
    x64_movdqu_rm(a, tmp_xmm, RAX, 0);
    x64_sse38_op(a, 0xdc, blk_xmm, tmp_xmm);     // aesenc
    x64_add_ri(a, true, RAX, 16);
    x64_sub_ri(a, true, RDX, 1);
    x64_jcc(a, CC_NE, rloop);
    x64_movdqu_rm(a, tmp_xmm, RAX, 0);
    x64_sse38_op(a, 0xdd, blk_xmm, tmp_xmm);     // aesenclast
}

// GHASH a slice (ptr in RSI, len in RCX) into xmm0 using H1 in xmm13 (and H2..H4 in xmm12..xmm10 if use4).
// Assumes xmm15=bswap, xmm14=poly, RBP=scratch frame ([RBP+64..80]=partial_blk).
fn dd_emit_ghash_slice(a: X64Asm&, use4: bool) {
    let loop4 = x64_new_label(a);
    let loop1 = x64_new_label(a);
    let tail_chk = x64_new_label(a);
    let tail_copy = x64_new_label(a);
    let done = x64_new_label(a);

    if use4 {
        x64_bind(a, loop4);
        x64_cmp_ri(a, true, RCX, 64);
        x64_jcc(a, CC_B, loop1);

        // Block 0 XOR Y, multiplied by H4 (xmm10)
        x64_movdqu_rm(a, 4, RSI, 0);
        x64_sse38_op(a, 0x00, 4, 15);
        x64_sse_op(a, 0x66, 0xef, 4, 0);         // a = Y ^ C0
        x64_sse_op(a, 0x66, 0x6f, 1, 4);
        x64_sse3a_op_imm(a, 0x44, 1, 10, 0x00);  // lo = a0 * H4_0
        x64_sse_op(a, 0x66, 0x6f, 2, 4);
        x64_sse3a_op_imm(a, 0x44, 2, 10, 0x11);  // hi = a1 * H4_1
        x64_pshufd(a, 3, 4, 0x4e);
        x64_sse_op(a, 0x66, 0xef, 3, 4);
        x64_pshufd(a, 5, 10, 0x4e);
        x64_sse_op(a, 0x66, 0xef, 5, 10);
        x64_sse3a_op_imm(a, 0x44, 3, 5, 0x00);   // mid

        // Blocks 1, 2, 3 multiplied by H3 (xmm11), H2 (xmm12), H1 (xmm13)
        let disps: i32[3] = [16, 32, 48];
        let hregs: u8[3] = [11, 12, 13];
        for idx in 3 {
            let disp = disps[idx];
            let hr = hregs[idx];
            x64_movdqu_rm(a, 4, RSI, disp);
            x64_sse38_op(a, 0x00, 4, 15);
            x64_sse_op(a, 0x66, 0x6f, 6, 4);
            x64_sse3a_op_imm(a, 0x44, 6, hr, 0x00);
            x64_sse_op(a, 0x66, 0xef, 1, 6);
            x64_sse_op(a, 0x66, 0x6f, 7, 4);
            x64_sse3a_op_imm(a, 0x44, 7, hr, 0x11);
            x64_sse_op(a, 0x66, 0xef, 2, 7);
            x64_pshufd(a, 6, 4, 0x4e);
            x64_sse_op(a, 0x66, 0xef, 6, 4);
            x64_pshufd(a, 5, hr, 0x4e);
            x64_sse_op(a, 0x66, 0xef, 5, hr);
            x64_sse3a_op_imm(a, 0x44, 6, 5, 0x00);
            x64_sse_op(a, 0x66, 0xef, 3, 6);
        }

        // Combine Karatsuba terms and reduce once into xmm0
        x64_sse_op(a, 0x66, 0xef, 3, 1);
        x64_sse_op(a, 0x66, 0xef, 3, 2);
        x64_sse_op(a, 0x66, 0x6f, 4, 3);
        x64_sse_shift_imm(a, 0x73, 7, 4, 8);
        x64_sse_op(a, 0x66, 0xef, 1, 4);         // x_lo
        x64_sse_shift_imm(a, 0x73, 3, 3, 8);
        x64_sse_op(a, 0x66, 0xef, 2, 3);         // x_hi
        x64_sse_op(a, 0x66, 0x6f, 4, 1);
        x64_sse3a_op_imm(a, 0x44, 4, 14, 0x10);
        x64_pshufd(a, 1, 1, 0x4e);
        x64_sse_op(a, 0x66, 0xef, 1, 4);
        x64_sse_op(a, 0x66, 0x6f, 4, 1);
        x64_sse3a_op_imm(a, 0x44, 4, 14, 0x10);
        x64_pshufd(a, 1, 1, 0x4e);
        x64_sse_op(a, 0x66, 0xef, 1, 4);
        x64_sse_op(a, 0x66, 0x6f, 0, 1);
        x64_sse_op(a, 0x66, 0xef, 0, 2);

        x64_add_ri(a, true, RSI, 64);
        x64_sub_ri(a, true, RCX, 64);
        x64_jmp(a, loop4);
    }

    x64_bind(a, loop1);
    x64_cmp_ri(a, true, RCX, 16);
    x64_jcc(a, CC_B, tail_chk);
    x64_movdqu_rm(a, 4, RSI, 0);
    x64_sse38_op(a, 0x00, 4, 15);
    x64_sse_op(a, 0x66, 0xef, 0, 4);
    dd_emit_ghash_mul1(a, 0, 13, 14, 1, 2, 3, 4);
    x64_add_ri(a, true, RSI, 16);
    x64_sub_ri(a, true, RCX, 16);
    x64_jmp(a, loop1);

    x64_bind(a, tail_chk);
    x64_test_rr(a, true, RCX, RCX);
    x64_jcc(a, CC_E, done);
    x64_sse_op(a, 0x66, 0xef, 4, 4);             // pxor xmm4, xmm4
    x64_movdqu_mr(a, RBP, 64, 4);
    x64_lea_disp(a, RDI, RBP, 64);
    x64_bind(a, tail_copy);
    x64_load_disp8_zx(a, RAX, RSI, 0);
    x64_store_disp8(a, RDI, 0, RAX);
    x64_add_ri(a, true, RSI, 1);
    x64_add_ri(a, true, RDI, 1);
    x64_sub_ri(a, true, RCX, 1);
    x64_jcc(a, CC_NE, tail_copy);
    x64_movdqu_rm(a, 4, RBP, 64);
    x64_sse38_op(a, 0x00, 4, 15);
    x64_sse_op(a, 0x66, 0xef, 0, 4);
    dd_emit_ghash_mul1(a, 0, 13, 14, 1, 2, 3, 4);
    x64_bind(a, done);
}

// Direct x64 fast paths dispatched before support_enter (slices == 0).
fn dd_fast_call(a: X64Asm&, name: const u8[:], fail: i64) {
    if name == "dd_file_equal" { dd_fast_dd_file_equal(a, fail); return; }
    if name == "wt_preopen" { dd_fast_wt_preopen(a, fail); return; }
    if name == "dd_gcm_init" { dd_fast_dd_gcm_init(a, fail); return; }
    if name == "dd_gcm_crypt" { dd_fast_dd_gcm_crypt(a, fail); return; }
    if name == "dd_p256_mul" { dd_fast_dd_p256_mul(a, fail); return; }
    if name == "dd_p256_shamir" { dd_fast_dd_p256_shamir(a, fail); return; }
    if name == "dd_sha256_blocks" { dd_fast_dd_sha256_blocks(a, fail); return; }
    if name == "dd_sha512_blocks" { dd_fast_dd_sha512_blocks(a, fail); return; }
    if name == "dd_x25519" { dd_fast_dd_x25519(a, fail); return; }
    if name == "dd_keccak_f1600" { dd_fast_dd_keccak_f1600(a, fail); return; }
    if name == "dd_mlkem_op" { dd_fast_dd_mlkem_op(a, fail); return; }
    if name == "dd_p256_scalars" { dd_fast_dd_p256_scalars(a, fail); return; }
}

fn dd_fast_dd_file_equal(a: X64Asm&, fail: i64) {
    // Exact B19 full-file equality + EOF check.
    // Uses a per-worker pre-mapped 64 KiB anonymous scratch buffer (GL_HTTPS_SCRATCH)
    // so full CA bundles stream in L2-cache/DTLB-hot 64 KiB chunks + 1B EOF probe,
    // with CPUID-gated AVX2 256B/iter (SSE2 32B/iter fallback) compare.
    // Args: [RSP+24]=src, [RSP+16]=size, [RSP+8]=fd
    let einval = x64_new_label(a);
    let have_buf = x64_new_label(a);
    let read_loop = x64_new_label(a);
    let retry_read = x64_new_label(a);
    let cmp_avx2 = x64_new_label(a);
    let cmp_avx2_done = x64_new_label(a);
    let cmp32_loop = x64_new_label(a);
    let cmp8_check = x64_new_label(a);
    let cmp8_loop = x64_new_label(a);
    let cmp1_check = x64_new_label(a);
    let cmp1_loop = x64_new_label(a);
    let next_chunk = x64_new_label(a);
    let mismatch_vzero = x64_new_label(a);
    let mismatch = x64_new_label(a);
    let done_ret = x64_new_label(a);

    // Validate fd in [0, 2^31-1] and size in [1, 1048576].
    x64_mov_rm(a, true, RDI, RSP, 8);   // fd
    x64_test_rr(a, true, RDI, RDI);
    x64_jcc(a, CC_L, einval);
    x64_cmp_ri(a, true, RDI, 2147483647);
    x64_jcc(a, CC_G, einval);
    x64_mov_rm(a, true, R9, RSP, 16);   // size
    x64_cmp_ri(a, true, R9, 1);
    x64_jcc(a, CC_L, einval);
    x64_cmp_ri(a, true, R9, 1048576);
    x64_jcc(a, CC_G, einval);
    x64_mov_rm(a, true, R8, RSP, 24);   // src
    host_range(a, R8, R9, fail);
    x64_add_rr(a, true, R8, R12);       // R8 = guest_base + src

    x64_push(a, RBX);
    x64_push(a, RBP);

    // Lazy-allocate per-worker 64 KiB anonymous scratch buffer in GL_HTTPS_SCRATCH.
    x64_mov_rm(a, true, RBP, R15, GL_HTTPS_SCRATCH);
    x64_test_rr(a, true, RBP, RBP);
    x64_jcc(a, CC_NE, have_buf);
    x64_push(a, RDI);
    x64_push(a, R8);
    x64_push(a, R9);
    x64_xor_rr(a, false, RDI, RDI);     // addr = NULL
    x64_mov_ri32(a, RSI, 65536);        // len = 64 KiB
    x64_mov_ri32(a, RDX, 3);            // PROT_READ | PROT_WRITE
    x64_mov_ri32(a, R10, 0x22);         // MAP_PRIVATE | MAP_ANONYMOUS
    x64_mov_ri64(a, R8, 0xffffffffffffffff); // fd = -1
    x64_xor_rr(a, false, R9, R9);       // offset = 0
    x64_mov_ri32(a, RAX, 9);            // SYS_mmap
    x64_syscall(a);
    x64_pop(a, R9);
    x64_pop(a, R8);
    x64_pop(a, RDI);
    x64_cmp_ri(a, true, RAX, -4095);
    x64_jcc(a, CC_AE, done_ret);        // mmap failed -> return -errno
    x64_mov_rr(a, true, RBP, RAX);
    x64_mov_mr(a, true, R15, GL_HTTPS_SCRATCH, RBP);

    x64_bind(a, have_buf);
    x64_xor_rr(a, false, R10, R10);     // R10 = offset = 0

    x64_bind(a, read_loop);
    x64_mov_rr(a, true, RBX, R9);
    x64_cmp_ri(a, true, RBX, 65536);
    x64_jcc(a, CC_LE, retry_read);
    x64_mov_ri32(a, RBX, 65536);        // RBX = min(remaining, 65536)

    x64_bind(a, retry_read);
    x64_mov_rr(a, true, RSI, RBP);      // buf = cached 64 KiB scratch
    x64_mov_rr(a, true, RDX, RBX);      // count = min(remaining, 65536)
    x64_mov_ri32(a, RAX, 17);           // SYS_pread64(fd=RDI, buf=RSI, count=RDX, offset=R10)
    x64_syscall(a);
    x64_cmp_ri(a, true, RAX, -4);       // EINTR
    x64_jcc(a, CC_E, retry_read);
    x64_test_rr(a, true, RAX, RAX);
    x64_jcc(a, CC_L, done_ret);         // negative errno
    // B19: any short read (including premature EOF) returns 0 and triggers
    // the original bounded read_extent fallback on the same open fd.
    x64_cmp_rr(a, true, RAX, RBX);
    x64_jcc(a, CC_NE, mismatch);

    // Compare RBX bytes: [RSI] vs [R8], advancing RSI and R8.
    x64_mov_rr(a, true, RCX, RBX);
    // CPUID-gated AVX2 256B/iter + 128B + 64B fast loop (bit 1 of GL_FEATURES).
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 2);
    x64_jcc(a, CC_E, cmp32_loop);
    let cmp_avx2_256 = x64_new_label(a);
    let cmp_avx2_64 = x64_new_label(a);
    x64_cmp_ri(a, true, RCX, 256);
    x64_jcc(a, CC_B, cmp_avx2);
    x64_bind(a, cmp_avx2_256);
    a.code.append([0xc5, 0xfe, 0x6f, 0x06]);             // vmovdqu ymm0, [rsi]
    a.code.append([0xc4, 0xc1, 0x7d, 0x74, 0x00]);       // vpcmpeqb ymm0, ymm0, [r8]
    a.code.append([0xc5, 0xfe, 0x6f, 0x56, 0x20]);       // vmovdqu ymm2, [rsi+32]
    a.code.append([0xc4, 0xc1, 0x6d, 0x74, 0x50, 0x20]); // vpcmpeqb ymm2, ymm2, [r8+32]
    a.code.append([0xc5, 0xfe, 0x6f, 0x66, 0x40]);       // vmovdqu ymm4, [rsi+64]
    a.code.append([0xc4, 0xc1, 0x5d, 0x74, 0x60, 0x40]); // vpcmpeqb ymm4, ymm4, [r8+64]
    a.code.append([0xc5, 0xfe, 0x6f, 0x76, 0x60]);       // vmovdqu ymm6, [rsi+96]
    a.code.append([0xc4, 0xc1, 0x4d, 0x74, 0x70, 0x60]); // vpcmpeqb ymm6, ymm6, [r8+96]
    a.code.append([0xc5, 0xfd, 0xdb, 0xc2]);             // vpand ymm0, ymm0, ymm2
    a.code.append([0xc5, 0xdd, 0xdb, 0xe6]);             // vpand ymm4, ymm4, ymm6
    a.code.append([0xc5, 0xfd, 0xdb, 0xc4]);             // vpand ymm0, ymm0, ymm4
    x64_add_ri(a, true, RSI, 128);
    x64_add_ri(a, true, R8, 128);
    a.code.append([0xc5, 0xfe, 0x6f, 0x0e]);             // vmovdqu ymm1, [rsi]
    a.code.append([0xc4, 0xc1, 0x75, 0x74, 0x08]);       // vpcmpeqb ymm1, ymm1, [r8]
    a.code.append([0xc5, 0xfe, 0x6f, 0x56, 0x20]);       // vmovdqu ymm2, [rsi+32]
    a.code.append([0xc4, 0xc1, 0x6d, 0x74, 0x50, 0x20]); // vpcmpeqb ymm2, ymm2, [r8+32]
    a.code.append([0xc5, 0xfe, 0x6f, 0x66, 0x40]);       // vmovdqu ymm4, [rsi+64]
    a.code.append([0xc4, 0xc1, 0x5d, 0x74, 0x60, 0x40]); // vpcmpeqb ymm4, ymm4, [r8+64]
    a.code.append([0xc5, 0xfe, 0x6f, 0x76, 0x60]);       // vmovdqu ymm6, [rsi+96]
    a.code.append([0xc4, 0xc1, 0x4d, 0x74, 0x70, 0x60]); // vpcmpeqb ymm6, ymm6, [r8+96]
    a.code.append([0xc5, 0xf5, 0xdb, 0xca]);             // vpand ymm1, ymm1, ymm2
    a.code.append([0xc5, 0xdd, 0xdb, 0xe6]);             // vpand ymm4, ymm4, ymm6
    a.code.append([0xc5, 0xf5, 0xdb, 0xcc]);             // vpand ymm1, ymm1, ymm4
    a.code.append([0xc5, 0xfd, 0xdb, 0xc1]);             // vpand ymm0, ymm0, ymm1
    a.code.append([0xc5, 0xfd, 0xd7, 0xc0]);             // vpmovmskb eax, ymm0
    x64_cmp_ri(a, false, RAX, -1);
    x64_jcc(a, CC_NE, mismatch_vzero);
    x64_add_ri(a, true, RSI, 128);
    x64_add_ri(a, true, R8, 128);
    x64_sub_ri(a, true, RCX, 256);
    x64_cmp_ri(a, true, RCX, 256);
    x64_jcc(a, CC_AE, cmp_avx2_256);

    x64_bind(a, cmp_avx2);
    x64_cmp_ri(a, true, RCX, 128);
    x64_jcc(a, CC_B, cmp_avx2_64);
    a.code.append([0xc5, 0xfe, 0x6f, 0x06]);             // vmovdqu ymm0, [rsi]
    a.code.append([0xc4, 0xc1, 0x7d, 0x74, 0x00]);       // vpcmpeqb ymm0, ymm0, [r8]
    a.code.append([0xc5, 0xfe, 0x6f, 0x56, 0x20]);       // vmovdqu ymm2, [rsi+32]
    a.code.append([0xc4, 0xc1, 0x6d, 0x74, 0x50, 0x20]); // vpcmpeqb ymm2, ymm2, [r8+32]
    a.code.append([0xc5, 0xfe, 0x6f, 0x66, 0x40]);       // vmovdqu ymm4, [rsi+64]
    a.code.append([0xc4, 0xc1, 0x5d, 0x74, 0x60, 0x40]); // vpcmpeqb ymm4, ymm4, [r8+64]
    a.code.append([0xc5, 0xfe, 0x6f, 0x76, 0x60]);       // vmovdqu ymm6, [rsi+96]
    a.code.append([0xc4, 0xc1, 0x4d, 0x74, 0x70, 0x60]); // vpcmpeqb ymm6, ymm6, [r8+96]
    a.code.append([0xc5, 0xfd, 0xdb, 0xc2]);             // vpand ymm0, ymm0, ymm2
    a.code.append([0xc5, 0xdd, 0xdb, 0xe6]);             // vpand ymm4, ymm4, ymm6
    a.code.append([0xc5, 0xfd, 0xdb, 0xc4]);             // vpand ymm0, ymm0, ymm4
    a.code.append([0xc5, 0xfd, 0xd7, 0xc0]);             // vpmovmskb eax, ymm0
    x64_cmp_ri(a, false, RAX, -1);
    x64_jcc(a, CC_NE, mismatch_vzero);
    x64_add_ri(a, true, RSI, 128);
    x64_add_ri(a, true, R8, 128);
    x64_sub_ri(a, true, RCX, 128);
    x64_bind(a, cmp_avx2_64);
    x64_cmp_ri(a, true, RCX, 64);
    x64_jcc(a, CC_B, cmp_avx2_done);
    a.code.append([0xc5, 0xfe, 0x6f, 0x06]);
    a.code.append([0xc4, 0xc1, 0x7d, 0x74, 0x00]);
    a.code.append([0xc5, 0xfe, 0x6f, 0x56, 0x20]);
    a.code.append([0xc4, 0xc1, 0x6d, 0x74, 0x50, 0x20]);
    a.code.append([0xc5, 0xfd, 0xdb, 0xc2]);
    a.code.append([0xc5, 0xfd, 0xd7, 0xc0]);
    x64_cmp_ri(a, false, RAX, -1);
    x64_jcc(a, CC_NE, mismatch_vzero);
    x64_add_ri(a, true, RSI, 64);
    x64_add_ri(a, true, R8, 64);
    x64_sub_ri(a, true, RCX, 64);
    x64_bind(a, cmp_avx2_done);
    a.code.append([0xc5, 0xf8, 0x77]);                   // vzeroupper

    x64_bind(a, cmp32_loop);
    x64_cmp_ri(a, true, RCX, 32);
    x64_jcc(a, CC_B, cmp8_check);
    x64_movdqu_rm(a, 0, RSI, 0);
    x64_movdqu_rm(a, 1, R8, 0);
    x64_sse_op(a, 0x66, 0x74, 0, 1);    // pcmpeqb xmm0, xmm1
    x64_movdqu_rm(a, 2, RSI, 16);
    x64_movdqu_rm(a, 3, R8, 16);
    x64_sse_op(a, 0x66, 0x74, 2, 3);    // pcmpeqb xmm2, xmm3
    x64_sse_op(a, 0x66, 0xdb, 0, 2);    // pand xmm0, xmm2
    x64_pmovmskb(a, RAX, 0);
    x64_cmp_ri(a, false, RAX, 0xffff);
    x64_jcc(a, CC_NE, mismatch);
    x64_add_ri(a, true, RSI, 32);
    x64_add_ri(a, true, R8, 32);
    x64_sub_ri(a, true, RCX, 32);
    x64_jmp(a, cmp32_loop);

    x64_bind(a, cmp8_check);
    x64_bind(a, cmp8_loop);
    x64_cmp_ri(a, true, RCX, 8);
    x64_jcc(a, CC_B, cmp1_check);
    x64_mov_rm(a, true, RAX, RSI, 0);
    x64_mov_rm(a, true, RDX, R8, 0);
    x64_cmp_rr(a, true, RAX, RDX);
    x64_jcc(a, CC_NE, mismatch);
    x64_add_ri(a, true, RSI, 8);
    x64_add_ri(a, true, R8, 8);
    x64_sub_ri(a, true, RCX, 8);
    x64_jmp(a, cmp8_loop);

    x64_bind(a, cmp1_check);
    x64_bind(a, cmp1_loop);
    x64_test_rr(a, true, RCX, RCX);
    x64_jcc(a, CC_E, next_chunk);
    x64_load_disp8_zx(a, RAX, RSI, 0);
    x64_load_disp8_zx(a, RDX, R8, 0);
    x64_cmp_rr(a, false, RAX, RDX);
    x64_jcc(a, CC_NE, mismatch);
    x64_add_ri(a, true, RSI, 1);
    x64_add_ri(a, true, R8, 1);
    x64_sub_ri(a, true, RCX, 1);
    x64_jmp(a, cmp1_loop);

    x64_bind(a, next_chunk);
    x64_add_rr(a, true, R10, RBX);
    x64_sub_rr(a, true, R9, RBX);
    x64_jcc(a, CC_NE, read_loop);

    // B19: unconditionally probe one byte at offset == size to confirm exact EOF.
    let eof_probe = x64_new_label(a);
    x64_bind(a, eof_probe);
    x64_mov_rr(a, true, RSI, RBP);
    x64_mov_ri32(a, RDX, 1);
    x64_mov_ri32(a, RAX, 17);           // SYS_pread64(fd=RDI, buf=RBP, count=1, offset=size)
    x64_syscall(a);
    x64_cmp_ri(a, true, RAX, -4);       // EINTR
    x64_jcc(a, CC_E, eof_probe);
    x64_test_rr(a, true, RAX, RAX);
    x64_jcc(a, CC_L, done_ret);         // negative errno
    x64_jcc(a, CC_NE, mismatch);        // extra byte beyond announced size
    x64_mov_ri32(a, RAX, 1);
    x64_jmp(a, done_ret);

    x64_bind(a, mismatch_vzero);
    a.code.append([0xc5, 0xf8, 0x77]);  // vzeroupper
    x64_bind(a, mismatch);
    x64_xor_rr(a, false, RAX, RAX);

    x64_bind(a, done_ret);
    x64_pop(a, RBP);
    x64_pop(a, RBX);
    host_return(a, 3, true);

    x64_bind(a, einval);
    x64_mov_ri64(a, RAX, 0xffffffffffffffea); // -22 (EINVAL)
    host_return(a, 3, true);
    return;
}

fn dd_fast_wt_preopen(a: X64Asm&, fail: i64) {
    // Direct x64 fast path when path exactly matches grant_fd(0)'s canonical
    // kernel path (zero 20 KiB runner stack zero-fills; falls through on any other case).
    // Args: [RSP+16]=ptr, [RSP+8]=len
    let slow = x64_new_label(a);
    let slow_pop = x64_new_label(a);
    let fmt_len = x64_new_label(a);
    let fmt_loop = x64_new_label(a);
    let cmp_loop = x64_new_label(a);
    let retry_open = x64_new_label(a);

    x64_mov_rm(a, true, R9, RSP, 8);    // len
    x64_cmp_ri(a, true, R9, 1);
    x64_jcc(a, CC_L, slow);
    x64_cmp_ri(a, true, R9, 4095);
    x64_jcc(a, CC_G, slow);
    x64_mov_rm(a, true, RAX, R15, DIR_COUNT);
    x64_cmp_ri(a, true, RAX, 1);
    x64_jcc(a, CC_L, slow);
    x64_mov_rm(a, true, R10, R15, DIR_FDS); // R10 = grant_fd(0)
    x64_test_rr(a, true, R10, R10);
    x64_jcc(a, CC_L, slow);
    x64_mov_rm(a, true, R8, RSP, 16);   // ptr
    host_range(a, R8, R9, fail);
    x64_add_rr(a, true, R8, R12);       // R8 = guest path ptr

    // Probe-allocate 4160 bytes on stack: [RSP+0..32]=link, [RSP+32..56]=open_how, [RSP+64..4160]=buf
    x64_push(a, RBX);
    x64_sub_ri(a, true, RSP, 4096);
    x64_mov_mr(a, false, RSP, 0, RAX);
    x64_sub_ri(a, true, RSP, 64);

    // Write "/proc/self/fd/" (14 bytes) into [RSP+0..14]
    x64_mov_ri64(a, RAX, 0x65732f636f72702f); // "/proc/se"
    x64_mov_mr(a, true, RSP, 0, RAX);
    x64_mov_ri64(a, RAX, 0x00002f64662f666c); // "lf/fd/\0\0"
    x64_mov_mr(a, true, RSP, 8, RAX);

    // Format decimal R10 (grant_fd >= 0) at [RSP+14..]
    let fmt_general = x64_new_label(a);
    let do_readlink = x64_new_label(a);
    x64_cmp_ri(a, true, R10, 10);
    x64_jcc(a, CC_AE, fmt_general);
    x64_mov_rr(a, false, RAX, R10);
    x64_add_ri(a, false, RAX, 48);
    x64_store_disp8(a, RSP, 14, RAX);
    x64_xor_rr(a, false, RAX, RAX);
    x64_store_disp8(a, RSP, 15, RAX);
    x64_jmp(a, do_readlink);

    x64_bind(a, fmt_general);
    x64_mov_rr(a, true, RAX, R10);
    x64_mov_ri32(a, RCX, 14);
    x64_bind(a, fmt_len);
    x64_cmp_ri(a, true, RAX, 10);
    x64_jcc(a, CC_B, fmt_loop);
    x64_xor_rr(a, false, RDX, RDX);
    x64_mov_ri32(a, RSI, 10);
    x64_div(a, true, RSI);
    x64_add_ri(a, true, RCX, 1);
    x64_jmp(a, fmt_len);
    x64_bind(a, fmt_loop);
    x64_xor_rr(a, false, RAX, RAX);
    x64_store_idx8_d(a, RSP, RCX, RAX, 1); // NUL terminator at [RSP+RCX+1]
    x64_mov_rr(a, true, RAX, R10);
    let fmt_dig = x64_new_label(a);
    x64_bind(a, fmt_dig);
    x64_xor_rr(a, false, RDX, RDX);
    x64_mov_ri32(a, RSI, 10);
    x64_div(a, true, RSI);
    x64_add_ri(a, false, RDX, 48);
    x64_store_idx8(a, RSP, RCX, RDX);
    x64_sub_ri(a, true, RCX, 1);
    x64_cmp_ri(a, true, RCX, 14);
    x64_jcc(a, CC_GE, fmt_dig);

    // SYS_readlink(link=RSP, buf=RSP+64, size=4096)
    x64_bind(a, do_readlink);
    x64_mov_rr(a, true, RDI, RSP);
    x64_lea_disp(a, RSI, RSP, 64);
    x64_mov_ri32(a, RDX, 4096);
    x64_mov_ri32(a, RAX, 89);
    x64_syscall(a);
    x64_cmp_rr(a, true, RAX, R9);
    x64_jcc(a, CC_NE, slow_pop);
    // Reject "/" root sentinel (let cli_open handle root grant) and require leading '/'
    x64_cmp_ri(a, true, RAX, 1);
    x64_jcc(a, CC_E, slow_pop);
    x64_load_disp8_zx(a, RAX, RSP, 64);
    x64_cmp_ri(a, false, RAX, 47); // '/'
    x64_jcc(a, CC_NE, slow_pop);

    // Compare R9 bytes: [RSP+64] vs [R8], rejecting backslash (92) to match normalize().
    // 8-byte SWAR loop + 1-byte tail; preserves R10 = grant_fd(0).
    x64_lea_disp(a, RSI, RSP, 64);
    x64_mov_rr(a, true, RDI, R8);
    x64_mov_rr(a, true, RCX, R9);
    let cmp8_loop = x64_new_label(a);
    let cmp1_chk = x64_new_label(a);
    let cmp_done = x64_new_label(a);
    x64_cmp_ri(a, true, RCX, 8);
    x64_jcc(a, CC_B, cmp1_chk);
    x64_mov_ri64(a, RBX, 0x5c5c5c5c5c5c5c5c);
    x64_mov_ri64(a, R8, 0x0101010101010101);
    x64_mov_ri64(a, R9, 0x8080808080808080);
    x64_bind(a, cmp8_loop);
    x64_mov_rm(a, true, RAX, RSI, 0);
    x64_mov_rm(a, true, RDX, RDI, 0);
    x64_cmp_rr(a, true, RAX, RDX);
    x64_jcc(a, CC_NE, slow_pop);
    x64_xor_rr(a, true, RAX, RBX);
    x64_mov_rr(a, true, RDX, RAX);
    x64_sub_rr(a, true, RDX, R8);
    x64_alu_ri(a, true, 6, RAX, -1);     // ~v
    x64_and_rr(a, true, RDX, RAX);
    x64_test_rr(a, true, RDX, R9);
    x64_jcc(a, CC_NE, slow_pop);
    x64_add_ri(a, true, RSI, 8);
    x64_add_ri(a, true, RDI, 8);
    x64_sub_ri(a, true, RCX, 8);
    x64_cmp_ri(a, true, RCX, 8);
    x64_jcc(a, CC_AE, cmp8_loop);
    x64_bind(a, cmp1_chk);
    x64_test_rr(a, true, RCX, RCX);
    x64_jcc(a, CC_E, cmp_done);
    x64_bind(a, cmp_loop);
    x64_load_disp8_zx(a, RAX, RSI, 0);
    x64_load_disp8_zx(a, RDX, RDI, 0);
    x64_cmp_rr(a, false, RAX, RDX);
    x64_jcc(a, CC_NE, slow_pop);
    x64_cmp_ri(a, false, RAX, 92); // '\\'
    x64_jcc(a, CC_E, slow_pop);
    x64_add_ri(a, true, RSI, 1);
    x64_add_ri(a, true, RDI, 1);
    x64_sub_ri(a, true, RCX, 1);
    x64_jcc(a, CC_NE, cmp_loop);
    x64_bind(a, cmp_done);

    // Exact grant_fd(0) match! openat2(grant_fd(0), ".", {0x90000, 0, 8}, 24)
    x64_mov_ri32(a, RAX, 46);           // ".\0"
    x64_mov_mr(a, false, RSP, 0, RAX);
    x64_mov_ri32(a, RAX, 0x90000);      // O_RDONLY | O_DIRECTORY | O_CLOEXEC
    x64_mov_mr(a, true, RSP, 32, RAX);
    x64_xor_rr(a, false, RAX, RAX);
    x64_mov_mr(a, true, RSP, 40, RAX);
    x64_mov_ri32(a, RAX, 8);            // RESOLVE_BENEATH
    x64_mov_mr(a, true, RSP, 48, RAX);
    x64_mov_ri32(a, RBX, 8);
    x64_bind(a, retry_open);
    x64_mov_rr(a, true, RDI, R10);
    x64_mov_rr(a, true, RSI, RSP);
    x64_lea_disp(a, RDX, RSP, 32);
    x64_mov_ri32(a, R10, 24);
    x64_mov_ri32(a, RAX, 437);          // SYS_openat2
    x64_syscall(a);
    x64_cmp_ri(a, true, RAX, 0);
    let ret_ok = x64_new_label(a);
    x64_jcc(a, CC_GE, ret_ok);
    x64_cmp_ri(a, true, RAX, -11);      // EAGAIN
    x64_jcc(a, CC_NE, slow_pop);
    x64_mov_rm(a, true, R10, R15, DIR_FDS);
    x64_sub_ri(a, true, RBX, 1);
    x64_jcc(a, CC_NE, retry_open);
    x64_jmp(a, slow_pop);

    x64_bind(a, ret_ok);
    x64_add_ri(a, true, RSP, 4160);
    x64_pop(a, RBX);
    host_return(a, 2, true);

    x64_bind(a, slow_pop);
    x64_add_ri(a, true, RSP, 4160);
    x64_pop(a, RBX);
    x64_bind(a, slow);
    return;
}

fn dd_fast_dd_gcm_init(a: X64Asm&, fail: i64) {
    // CPUID-gated AES-NI key expansion (AES-128 and AES-256) + H = AES_Enc(0^128).
    // Constant-time hardware instructions; zeroizes all XMM registers before return.
    // Args: [RSP+48]=key_ptr, [RSP+40]=key_len, [RSP+32]=rk_ptr, [RSP+24]=rk_len,
    //       [RSP+16]=h_ptr, [RSP+8]=h_len
    // Returns 1 on success, 0 if CPU lacks AES-NI+PCLMULQDQ+SSSE3 or key_len != 16,32.
    let fallback = x64_new_label(a);
    let aes256 = x64_new_label(a);
    let do_h = x64_new_label(a);

    // Runtime CPUID gate (bit 2: AES-NI + PCLMULQDQ + SSSE3).
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 4);
    x64_jcc(a, CC_E, fallback);

    x64_mov_rm(a, true, RCX, RSP, 40);  // key_len
    x64_cmp_ri(a, true, RCX, 16);
    let key_ok = x64_new_label(a);
    x64_jcc(a, CC_E, key_ok);
    x64_cmp_ri(a, true, RCX, 32);
    x64_jcc(a, CC_NE, fallback);
    x64_bind(a, key_ok);

    x64_mov_rm(a, true, RAX, RSP, 24);  // rk_len
    x64_cmp_ri(a, true, RAX, 240);
    x64_jcc(a, CC_NE, fallback);
    x64_mov_rm(a, true, RAX, RSP, 8);   // h_len
    x64_cmp_ri(a, true, RAX, 16);
    x64_jcc(a, CC_NE, fallback);

    x64_mov_rm(a, true, RDI, RSP, 48);  // key_ptr
    host_range(a, RDI, RCX, fail);
    x64_add_rr(a, true, RDI, R12);

    x64_mov_rm(a, true, R8, RSP, 32);   // rk_ptr
    x64_mov_ri32(a, RDX, 240);
    host_range(a, R8, RDX, fail);
    x64_add_rr(a, true, R8, R12);

    x64_mov_rm(a, true, R10, RSP, 16);  // h_ptr
    x64_mov_ri32(a, RDX, 16);
    host_range(a, R10, RDX, fail);
    x64_add_rr(a, true, R10, R12);

    x64_cmp_ri(a, true, RCX, 32);
    x64_jcc(a, CC_E, aes256);

    // AES-128 key schedule (10 rounds, 11 round keys = 176 bytes).
    x64_movdqu_rm(a, 1, RDI, 0);
    x64_movdqu_mr(a, R8, 0, 1);
    let rcon128: u8[10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    for r in 10 {
        x64_sse3a_op_imm(a, 0xdf, 2, 1, rcon128[r]); // aeskeygenassist xmm2, xmm1, rcon
        x64_pshufd(a, 2, 2, 0xff);
        x64_sse_op(a, 0x66, 0x6f, 3, 1);
        x64_sse_shift_imm(a, 0x73, 7, 3, 4);         // pslldq xmm3, 4
        x64_sse_op(a, 0x66, 0xef, 1, 3);
        x64_sse_shift_imm(a, 0x73, 7, 3, 4);
        x64_sse_op(a, 0x66, 0xef, 1, 3);
        x64_sse_shift_imm(a, 0x73, 7, 3, 4);
        x64_sse_op(a, 0x66, 0xef, 1, 3);
        x64_sse_op(a, 0x66, 0xef, 1, 2);
        x64_movdqu_mr(a, R8, ((r + 1) as i32) * 16, 1);
    }
    x64_mov_ri32(a, R9, 10);
    x64_jmp(a, do_h);

    // AES-256 key schedule (14 rounds, 15 round keys = 240 bytes).
    x64_bind(a, aes256);
    x64_movdqu_rm(a, 1, RDI, 0);
    x64_movdqu_rm(a, 3, RDI, 16);
    x64_movdqu_mr(a, R8, 0, 1);
    x64_movdqu_mr(a, R8, 16, 3);
    let rcon256: u8[7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
    for i in 7 {
        x64_sse3a_op_imm(a, 0xdf, 2, 3, rcon256[i]); // aeskeygenassist xmm2, xmm3, rcon
        x64_pshufd(a, 2, 2, 0xff);
        x64_sse_op(a, 0x66, 0x6f, 4, 1);
        x64_sse_shift_imm(a, 0x73, 7, 4, 4);
        x64_sse_op(a, 0x66, 0xef, 1, 4);
        x64_sse_shift_imm(a, 0x73, 7, 4, 4);
        x64_sse_op(a, 0x66, 0xef, 1, 4);
        x64_sse_shift_imm(a, 0x73, 7, 4, 4);
        x64_sse_op(a, 0x66, 0xef, 1, 4);
        x64_sse_op(a, 0x66, 0xef, 1, 2);
        x64_movdqu_mr(a, R8, (i as i32) * 32 + 32, 1);
        if i < 6 {
            x64_sse3a_op_imm(a, 0xdf, 2, 1, 0x00);   // aeskeygenassist xmm2, xmm1, 0
            x64_pshufd(a, 2, 2, 0xaa);               // broadcast SubWord(X3)
            x64_sse_op(a, 0x66, 0x6f, 4, 3);
            x64_sse_shift_imm(a, 0x73, 7, 4, 4);
            x64_sse_op(a, 0x66, 0xef, 3, 4);
            x64_sse_shift_imm(a, 0x73, 7, 4, 4);
            x64_sse_op(a, 0x66, 0xef, 3, 4);
            x64_sse_shift_imm(a, 0x73, 7, 4, 4);
            x64_sse_op(a, 0x66, 0xef, 3, 4);
            x64_sse_op(a, 0x66, 0xef, 3, 2);
            x64_movdqu_mr(a, R8, (i as i32) * 32 + 48, 3);
        }
    }
    x64_mov_ri32(a, R9, 14);

    // Compute H = AES_Enc(0^128) into [R10] using R8=rk_ptr, R9=rounds.
    x64_bind(a, do_h);
    x64_sse_op(a, 0x66, 0xef, 0, 0);
    dd_emit_aes_block(a, 0, 5);
    x64_movdqu_mr(a, R10, 0, 0);
    // Zeroize all used XMM registers and volatile GPRs before returning.
    for r in 6 { x64_sse_op(a, 0x66, 0xef, r as! u8, r as! u8); }
    x64_xor_rr(a, false, RCX, RCX);
    x64_xor_rr(a, false, RDX, RDX);
    x64_xor_rr(a, false, RSI, RSI);
    x64_xor_rr(a, false, RDI, RDI);
    x64_xor_rr(a, false, R8, R8);
    x64_xor_rr(a, false, R9, R9);
    x64_xor_rr(a, false, R10, R10);
    x64_xor_rr(a, false, R11, R11);
    x64_mov_ri32(a, RAX, 1);
    host_return(a, 6, true);

    x64_bind(a, fallback);
    x64_xor_rr(a, false, RAX, RAX);
    host_return(a, 6, true);
    return;
}

fn dd_fast_dd_gcm_crypt(a: X64Asm&, fail: i64) {
    // CPUID-gated AES-NI + PCLMULQDQ bulk AES-128/192/256-GCM.
    // Zero-copy key schedule, J0, and tag: reads g.aes.rk, g.h_be, j0, tag directly.
    // Args: [RSP+104]=rk_ptr,   [RSP+96]=rk_len (240),
    //       [RSP+88]=h_ptr,     [RSP+80]=h_len (16),
    //       [RSP+72]=j0_ptr,    [RSP+64]=j0_len (16),
    //       [RSP+56]=tag_ptr,   [RSP+48]=tag_len (1..16, must be 16 for encrypt),
    //       [RSP+40]=aad_ptr,   [RSP+32]=aad_len,
    //       [RSP+24]=data_ptr,  [RSP+16]=data_len,
    //       [RSP+8]=flags ((rounds << 1) | encrypt)
    // Returns: 1 on success, 0 on decrypt auth failure (with data zeroed),
    //          -1 if CPU lacks AES-NI+PCLMULQDQ+SSSE3 (caller runs portable fallback).
    let unavail = x64_new_label(a);
    let rounds_ok = x64_new_label(a);
    let do_decrypt = x64_new_label(a);
    let dec_cmp_loop = x64_new_label(a);
    let dec_bad = x64_new_label(a);
    let finish_ret = x64_new_label(a);
    let sub_ctr = x64_new_label(a);
    let sub_tag = x64_new_label(a);

    // Runtime CPUID feature gate (bit 2: AES-NI + PCLMULQDQ + SSSE3).
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 4);
    x64_jcc(a, CC_E, unavail);

    // Validate flags: (rounds << 1) | encrypt, rounds in {10, 12, 14}.
    x64_mov_rm(a, true, RDX, RSP, 8);   // flags
    x64_mov_rr(a, true, RAX, RDX);
    x64_shift_imm(a, true, 5, RAX, 1);  // rounds = flags >> 1
    x64_cmp_ri(a, true, RAX, 10);
    x64_jcc(a, CC_E, rounds_ok);
    x64_cmp_ri(a, true, RAX, 12);
    x64_jcc(a, CC_E, rounds_ok);
    x64_cmp_ri(a, true, RAX, 14);
    x64_jcc(a, CC_NE, unavail);
    x64_bind(a, rounds_ok);

    // Validate fixed slice lengths and tag_len (16 on encrypt, 1..16 on decrypt).
    x64_mov_rm(a, true, RCX, RSP, 96);  // rk_len
    x64_cmp_ri(a, true, RCX, 240);
    x64_jcc(a, CC_NE, unavail);
    x64_mov_rm(a, true, RCX, RSP, 80);  // h_len
    x64_cmp_ri(a, true, RCX, 16);
    x64_jcc(a, CC_NE, unavail);
    x64_mov_rm(a, true, RCX, RSP, 64);  // j0_len
    x64_cmp_ri(a, true, RCX, 16);
    x64_jcc(a, CC_NE, unavail);
    x64_mov_rm(a, true, RCX, RSP, 48);  // tag_len
    x64_cmp_ri(a, true, RCX, 1);
    x64_jcc(a, CC_B, unavail);
    x64_cmp_ri(a, true, RCX, 16);
    x64_jcc(a, CC_A, unavail);
    x64_test_ri(a, false, RDX, 1);
    let tag_len_ok = x64_new_label(a);
    x64_jcc(a, CC_E, tag_len_ok);
    x64_cmp_ri(a, true, RCX, 16);
    x64_jcc(a, CC_NE, unavail);
    x64_bind(a, tag_len_ok);

    // Bounds-check all six guest slices before touching host memory.
    x64_mov_rm(a, true, RDI, RSP, 104); // rk_ptr
    x64_mov_ri32(a, RCX, 240);
    host_range(a, RDI, RCX, fail);
    x64_mov_rm(a, true, RDI, RSP, 88);  // h_ptr
    x64_mov_ri32(a, RCX, 16);
    host_range(a, RDI, RCX, fail);
    x64_mov_rm(a, true, RDI, RSP, 72);  // j0_ptr
    host_range(a, RDI, RCX, fail);
    x64_mov_rm(a, true, RDI, RSP, 56);  // tag_ptr
    x64_mov_rm(a, true, RCX, RSP, 48);  // tag_len
    host_range(a, RDI, RCX, fail);
    x64_mov_rm(a, true, RDI, RSP, 40);  // aad_ptr
    x64_mov_rm(a, true, RCX, RSP, 32);  // aad_len
    host_range(a, RDI, RCX, fail);
    x64_mov_rm(a, true, RDI, RSP, 24);  // data_ptr
    x64_mov_rm(a, true, RCX, RSP, 16);  // data_len
    host_range(a, RDI, RCX, fail);

    let ro_bswap = x64_add_v128_rodata(a, 0x08090a0b0c0d0e0f, 0x0001020304050607);
    let ro_ctr_swap = x64_add_v128_rodata(a, 0x0706050403020100, 0x0c0d0e0f0b0a0908);
    let ro_inc1 = x64_add_v128_rodata(a, 0x0000000000000000, 0x0000000100000000);
    let ro_poly = x64_add_v128_rodata(a, 0x0000000000000001, 0xc200000000000000);

    // Save RBX, RBP and set up 416-byte scratch frame at RBP (+432 to original RSP).
    // [RBP+0]=tail_ptr, [RBP+8]=tail_len, [RBP+32..47]=saved_ctr, [RBP+48..63]=saved_y,
    // [RBP+64..79]=partial/tag/len_blk, [RBP+80..159]=args,
    // [RBP+160..287]=H1..H8, [RBP+288..415]=H1_xor..H8_xor.
    x64_push(a, RBX);
    x64_push(a, RBP);
    x64_sub_ri(a, true, RSP, 416);
    x64_mov_rr(a, true, RBP, RSP);

    x64_mov_rm(a, true, RAX, RBP, 472); x64_add_rr(a, true, RAX, R12); x64_mov_mr(a, true, RBP, 80, RAX);  // aad_ptr
    x64_mov_rm(a, true, RAX, RBP, 464);                                x64_mov_mr(a, true, RBP, 88, RAX);  // aad_len
    x64_mov_rm(a, true, RAX, RBP, 456); x64_add_rr(a, true, RAX, R12); x64_mov_mr(a, true, RBP, 96, RAX);  // data_ptr
    x64_mov_rm(a, true, RAX, RBP, 448);                                x64_mov_mr(a, true, RBP, 104, RAX); // data_len
    x64_mov_rm(a, true, RAX, RBP, 536); x64_add_rr(a, true, RAX, R12); x64_mov_mr(a, true, RBP, 112, RAX); // rk_ptr
    x64_mov_rm(a, true, RDX, RBP, 440);                                // flags
    x64_mov_rr(a, true, RAX, RDX);      x64_shift_imm(a, true, 5, RAX, 1); x64_mov_mr(a, true, RBP, 120, RAX); // rounds
    x64_mov_rm(a, true, RAX, RBP, 520); x64_add_rr(a, true, RAX, R12); x64_mov_mr(a, true, RBP, 128, RAX); // h_ptr
    x64_mov_rm(a, true, RAX, RBP, 504); x64_add_rr(a, true, RAX, R12); x64_mov_mr(a, true, RBP, 136, RAX); // j0_ptr
    x64_mov_rm(a, true, RAX, RBP, 488); x64_add_rr(a, true, RAX, R12); x64_mov_mr(a, true, RBP, 144, RAX); // tag_ptr
    x64_mov_rm(a, true, RAX, RBP, 480);                                x64_mov_mr(a, true, RBP, 152, RAX); // tag_len

    let dec_small = x64_new_label(a);
    let ghash8_loop = x64_new_label(a);
    let ghash8_avx_loop = x64_new_label(a);
    let ghash8_done = x64_new_label(a);
    let ghash8_cmp_loop = x64_new_label(a);
    let ghash8_dec_bad = x64_new_label(a);
    let finish_ret_stitch = x64_new_label(a);

    // Check encrypt bit (flags & 1): 1=encrypt, 0=decrypt.
    x64_test_ri(a, false, RDX, 1);
    x64_jcc(a, CC_E, do_decrypt);

    // ENCRYPT: CTR-encrypt data in place, then compute tag directly into [tag_ptr].
    x64_call(a, sub_ctr);
    x64_call(a, sub_tag);
    x64_mov_rm(a, true, RDI, RBP, 144); // tag_ptr
    x64_movdqu_mr(a, RDI, 0, 0);
    x64_mov_ri32(a, RAX, 1);
    x64_jmp(a, finish_ret);

    // DECRYPT: strictly verify-before-decrypt (DD_ABI.md#d31-bounded-webcrypto-provider).
    // For records >= 256 bytes, run 8-way aggregated Karatsuba PCLMULQDQ GHASH
    // over ciphertext without touching data_ptr, CT-verify the tag, and ONLY on
    // authentication success decrypt in place via sub_ctr. On auth failure zero
    // data_ptr[0..data_len] without ever producing unauthenticated plaintext.
    x64_bind(a, do_decrypt);
    x64_mov_rm(a, true, RCX, RBP, 104); // data_len
    x64_cmp_ri(a, true, RCX, 256);
    x64_jcc(a, CC_B, dec_small);

    // 1. Pre-shift H1 into xmm13, GHASH AAD into xmm0, save Y at [RBP+48].
    x64_mov_rm(a, true, R8, RBP, 112);  // rk_ptr
    x64_mov_rm(a, true, R9, RBP, 120);  // rounds
    x64_movdqu_rip(a, 15, ro_bswap);
    x64_movdqu_rip(a, 14, ro_poly);
    x64_mov_rm(a, true, RAX, RBP, 128); // h_ptr
    x64_movdqu_rm(a, 13, RAX, 0);
    x64_sse38_op(a, 0x00, 13, 15);
    x64_sse_op(a, 0x66, 0x6f, 1, 13);
    x64_sse_shift_imm(a, 0x72, 4, 1, 31);
    x64_pshufd(a, 1, 1, 0xff);
    x64_sse_op(a, 0x66, 0xdb, 1, 14);
    x64_sse_op(a, 0x66, 0x6f, 2, 13);
    x64_sse_shift_imm(a, 0x73, 2, 2, 63);
    x64_sse_shift_imm(a, 0x73, 7, 2, 8);
    x64_sse_shift_imm(a, 0x73, 6, 13, 1);
    x64_sse_op(a, 0x66, 0xeb, 13, 2);
    x64_sse_op(a, 0x66, 0xef, 13, 1);   // xmm13 = H1
    x64_sse_op(a, 0x66, 0xef, 0, 0);    // Y = 0
    x64_mov_rm(a, true, RSI, RBP, 80);  // aad_ptr
    x64_mov_rm(a, true, RCX, RBP, 88);  // aad_len
    dd_emit_ghash_slice(a, false);
    x64_movdqu_mr(a, RBP, 48, 0);       // save Y after AAD

    // 2. Precompute H1..H8 directly into xmm0..xmm7 (saving H1 at [RBP+160] for tail)
    // and Hk_xor at [RBP+288..400]. dd_emit_ghash_mul1 uses xmm8..xmm11 as temps.
    x64_sse_op(a, 0x66, 0x6f, 0, 13);   // xmm0 = H1
    x64_movdqu_mr(a, RBP, 160, 13);     // [RBP+160] = H1 for ghash8_done
    x64_pshufd(a, 8, 13, 0x4e);
    x64_sse_op(a, 0x66, 0xef, 8, 13);
    x64_movdqu_mr(a, RBP, 288, 8);      // [RBP+288] = H1_xor
    x64_sse_op(a, 0x66, 0x6f, 12, 13);  // xmm12 = cur H_k
    for k in 1..8 {
        dd_emit_ghash_mul1(a, 12, 13, 14, 8, 9, 10, 11);
        x64_sse_op(a, 0x66, 0x6f, k as! u8, 12);
        x64_pshufd(a, 8, 12, 0x4e);
        x64_sse_op(a, 0x66, 0xef, 8, 12);
        x64_movdqu_mr(a, RBP, 288 + (k as i32) * 16, 8);
    }

    // 3. Pass 1 (read-only over ciphertext): 8-way aggregated Karatsuba GHASH.
    // H1..H8 stay resident in xmm0..xmm7. Process k=7..1 (independent of Y)
    // before mixing Y into k=0 so the previous Montgomery reduction overlaps.
    x64_mov_rm(a, true, RSI, RBP, 96);  // data_ptr
    x64_mov_rm(a, true, RCX, RBP, 104); // data_len
    x64_movdqu_rm(a, 13, RBP, 48);      // xmm13 = Y
    x64_movdqu_rip(a, 15, ro_bswap);    // xmm15 = bswap

    // CPUID-gated 3-operand VEX 128-bit AVX GHASH path (bit 5 of GL_FEATURES).
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 32);
    x64_jcc(a, CC_E, ghash8_loop);

    x64_bind(a, ghash8_avx_loop);
    x64_cmp_ri(a, true, RCX, 128);
    x64_jcc(a, CC_B, ghash8_done);
    for step in 8 {
        let k = 7 - step;
        let h_reg = step as! u8;        // k=7 -> H1 (xmm0), ..., k=0 -> H8 (xmm7)
        let hx_off = 288 + (step as i32) * 16;
        dd_vex_rm(a, false, 1, 2, 0x6f, 14, 0, RSI, (k as i32) * 16);
        dd_vex_rr(a, false, 2, 1, 0x00, 14, 14, 15);     // vpshufb xmm14, xmm14, xmm15
        if step == 0 {
            dd_vex_rr_imm(a, false, 3, 1, 0x44, 9, 14, h_reg, 0x00);
            dd_vex_rr_imm(a, false, 3, 1, 0x44, 10, 14, h_reg, 0x11);
            dd_vex_rr_imm(a, false, 1, 1, 0x70, 11, 0, 14, 0x4e);
            dd_vex_rr(a, false, 1, 1, 0xef, 11, 11, 14);
            dd_vex_rm_imm(a, false, 3, 1, 0x44, 11, 11, RBP, hx_off, 0x00);
        } else if step < 7 {
            // Preserve xmm13 (running Y) until k == 0 (step == 7).
            dd_vex_rr_imm(a, false, 3, 1, 0x44, 12, 14, h_reg, 0x00);
            dd_vex_rr_imm(a, false, 3, 1, 0x44, 8, 14, h_reg, 0x11);
            dd_vex_rr(a, false, 1, 1, 0xef, 9, 9, 12);
            dd_vex_rr(a, false, 1, 1, 0xef, 10, 10, 8);
            dd_vex_rr_imm(a, false, 1, 1, 0x70, 12, 0, 14, 0x4e);
            dd_vex_rr(a, false, 1, 1, 0xef, 12, 12, 14);
            dd_vex_rm_imm(a, false, 3, 1, 0x44, 12, 12, RBP, hx_off, 0x00);
            dd_vex_rr(a, false, 1, 1, 0xef, 11, 11, 12);
        } else {
            // k == 0: mix Y (xmm13) into C0 last, freeing xmm13 for parallel mid term.
            dd_vex_rr(a, false, 1, 1, 0xef, 14, 14, 13);
            dd_vex_rr_imm(a, false, 3, 1, 0x44, 12, 14, h_reg, 0x00);
            dd_vex_rr_imm(a, false, 3, 1, 0x44, 8, 14, h_reg, 0x11);
            dd_vex_rr_imm(a, false, 1, 1, 0x70, 13, 0, 14, 0x4e);
            dd_vex_rr(a, false, 1, 1, 0xef, 13, 13, 14);
            dd_vex_rm_imm(a, false, 3, 1, 0x44, 13, 13, RBP, hx_off, 0x00);
            dd_vex_rr(a, false, 1, 1, 0xef, 9, 9, 12);
            dd_vex_rr(a, false, 1, 1, 0xef, 10, 10, 8);
            dd_vex_rr(a, false, 1, 1, 0xef, 11, 11, 13);
        }
    }
    // Karatsuba combine + 2-step Montgomery reduction -> Y (xmm13).
    dd_vex_rr(a, false, 1, 1, 0xef, 11, 11, 9);
    dd_vex_rr(a, false, 1, 1, 0xef, 11, 11, 10);
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 7, 14, 11, 8);   // vpslldq xmm14, xmm11, 8
    dd_vex_rr(a, false, 1, 1, 0xef, 9, 9, 14);           // x_lo
    dd_vex_rr_imm(a, false, 1, 1, 0x73, 3, 11, 11, 8);   // vpsrldq xmm11, xmm11, 8
    dd_vex_rr(a, false, 1, 1, 0xef, 10, 10, 11);         // x_hi
    dd_vmovdqu_rip(a, 14, ro_poly);
    dd_vex_rr_imm(a, false, 3, 1, 0x44, 11, 9, 14, 0x10);
    dd_vex_rr_imm(a, false, 1, 1, 0x70, 9, 0, 9, 0x4e);
    dd_vex_rr(a, false, 1, 1, 0xef, 9, 9, 11);
    dd_vex_rr_imm(a, false, 3, 1, 0x44, 11, 9, 14, 0x10);
    dd_vex_rr_imm(a, false, 1, 1, 0x70, 9, 0, 9, 0x4e);
    dd_vex_rr(a, false, 1, 1, 0xef, 9, 9, 11);
    dd_vex_rr(a, false, 1, 1, 0xef, 13, 9, 10);          // xmm13 = new Y
    x64_add_ri(a, true, RSI, 128);
    x64_sub_ri(a, true, RCX, 128);
    x64_jmp(a, ghash8_avx_loop);

    x64_bind(a, ghash8_loop);
    x64_cmp_ri(a, true, RCX, 128);
    x64_jcc(a, CC_B, ghash8_done);
    for step in 8 {
        let k = 7 - step;
        let h_reg = step as! u8;
        let hx_off = 288 + (step as i32) * 16;
        x64_movdqu_rm(a, 14, RSI, (k as i32) * 16);
        x64_sse38_op(a, 0x00, 14, 15);
        if step == 0 {
            x64_sse_op(a, 0x66, 0x6f, 9, 14);
            x64_sse3a_op_imm(a, 0x44, 9, h_reg, 0x00);   // lo
            x64_sse_op(a, 0x66, 0x6f, 10, 14);
            x64_sse3a_op_imm(a, 0x44, 10, h_reg, 0x11);  // hi
            x64_pshufd(a, 11, 14, 0x4e);
            x64_sse_op(a, 0x66, 0xef, 11, 14);
            x64_movdqu_rm(a, 12, RBP, hx_off);
            x64_sse3a_op_imm(a, 0x44, 11, 12, 0x00);     // mid
        } else {
            if step == 7 { x64_sse_op(a, 0x66, 0xef, 14, 13); } // C0 ^ Y
            x64_sse_op(a, 0x66, 0x6f, 12, 14);
            x64_sse3a_op_imm(a, 0x44, 12, h_reg, 0x00);
            x64_sse_op(a, 0x66, 0xef, 9, 12);            // lo ^=
            x64_sse_op(a, 0x66, 0x6f, 8, 14);
            x64_sse3a_op_imm(a, 0x44, 8, h_reg, 0x11);
            x64_sse_op(a, 0x66, 0xef, 10, 8);            // hi ^=
            x64_pshufd(a, 8, 14, 0x4e);
            x64_sse_op(a, 0x66, 0xef, 8, 14);
            x64_movdqu_rm(a, 12, RBP, hx_off);
            x64_sse3a_op_imm(a, 0x44, 8, 12, 0x00);
            x64_sse_op(a, 0x66, 0xef, 11, 8);            // mid ^=
        }
    }
    x64_sse_op(a, 0x66, 0xef, 11, 9);
    x64_sse_op(a, 0x66, 0xef, 11, 10);
    x64_sse_op(a, 0x66, 0x6f, 14, 11);
    x64_sse_shift_imm(a, 0x73, 7, 14, 8);
    x64_sse_op(a, 0x66, 0xef, 9, 14);                    // x_lo
    x64_sse_shift_imm(a, 0x73, 3, 11, 8);
    x64_sse_op(a, 0x66, 0xef, 10, 11);                   // x_hi
    x64_movdqu_rip(a, 14, ro_poly);
    x64_sse_op(a, 0x66, 0x6f, 11, 9);
    x64_sse3a_op_imm(a, 0x44, 11, 14, 0x10);
    x64_pshufd(a, 9, 9, 0x4e);
    x64_sse_op(a, 0x66, 0xef, 9, 11);
    x64_sse_op(a, 0x66, 0x6f, 11, 9);
    x64_sse3a_op_imm(a, 0x44, 11, 14, 0x10);
    x64_pshufd(a, 9, 9, 0x4e);
    x64_sse_op(a, 0x66, 0xef, 9, 11);
    x64_sse_op(a, 0x66, 0x6f, 13, 9);
    x64_sse_op(a, 0x66, 0xef, 13, 10);                   // xmm13 = new Y
    x64_add_ri(a, true, RSI, 128);
    x64_sub_ri(a, true, RCX, 128);
    x64_jmp(a, ghash8_loop);

    // 4. Finish GHASH over tail (< 128B) and length block, then CT-verify tag.
    x64_bind(a, ghash8_done);
    x64_sse_op(a, 0x66, 0x6f, 0, 13);                    // xmm0 = Y
    x64_movdqu_rm(a, 13, RBP, 160);                      // xmm13 = H1
    x64_movdqu_rip(a, 14, ro_poly);
    x64_movdqu_rip(a, 15, ro_bswap);
    dd_emit_ghash_slice(a, false);
    x64_mov_rm(a, true, RAX, RBP, 104);
    x64_shift_imm(a, true, 4, RAX, 3);
    x64_mov_mr(a, true, RBP, 64, RAX);
    x64_mov_rm(a, true, RDX, RBP, 88);
    x64_shift_imm(a, true, 4, RDX, 3);
    x64_mov_mr(a, true, RBP, 72, RDX);
    x64_movdqu_rm(a, 4, RBP, 64);
    x64_sse_op(a, 0x66, 0xef, 0, 4);
    dd_emit_ghash_mul1(a, 0, 13, 14, 1, 2, 3, 4);
    x64_sse38_op(a, 0x00, 0, 15);
    x64_sse_op(a, 0x66, 0x6f, 8, 0);
    x64_mov_rm(a, true, R8, RBP, 112);                   // rk_ptr
    x64_mov_rm(a, true, R9, RBP, 120);                   // rounds
    x64_mov_rm(a, true, RAX, RBP, 136);
    x64_movdqu_rm(a, 0, RAX, 0);
    dd_emit_aes_block(a, 0, 5);
    x64_sse_op(a, 0x66, 0xef, 0, 8);                     // xmm0 = computed tag
    x64_movdqu_mr(a, RBP, 64, 0);
    x64_mov_rm(a, true, RCX, RBP, 152);                  // tag_len
    x64_lea_disp(a, RSI, RBP, 64);
    x64_mov_rm(a, true, R8, RBP, 144);                   // expected tag_ptr
    x64_xor_rr(a, false, RAX, RAX);
    x64_bind(a, ghash8_cmp_loop);
    x64_load_disp8_zx(a, RDX, RSI, 0);
    x64_load_disp8_zx(a, R9, R8, 0);
    x64_xor_rr(a, false, RDX, R9);
    x64_or_rr(a, false, RAX, RDX);
    x64_add_ri(a, true, RSI, 1);
    x64_add_ri(a, true, R8, 1);
    x64_sub_ri(a, true, RCX, 1);
    x64_jcc(a, CC_NE, ghash8_cmp_loop);
    x64_test_rr(a, false, RAX, RAX);
    x64_jcc(a, CC_NE, ghash8_dec_bad);                   // clears data_ptr without ever decrypting
    // 5. Pass 2 (tag verified): decrypt full data_ptr[0..data_len] via sub_ctr.
    x64_call(a, sub_ctr);
    x64_mov_ri32(a, RAX, 1);
    x64_jmp(a, finish_ret_stitch);

    x64_bind(a, ghash8_dec_bad);
    x64_mov_rm(a, true, RDI, RBP, 96);  // data_ptr
    x64_mov_rm(a, true, RCX, RBP, 104); // data_len
    x64_xor_rr(a, false, RAX, RAX);
    a.code.append([0xf3, 0xaa]);        // rep stosb (zero destination on auth failure)
    x64_xor_rr(a, false, RAX, RAX);     // return 0
    x64_jmp(a, finish_ret_stitch);

    // Small-record DECRYPT (< 256B): verify-then-decrypt without H2..H8 setup.
    x64_bind(a, dec_small);
    x64_call(a, sub_tag);
    x64_movdqu_mr(a, RBP, 64, 0);       // computed tag at [RBP+64]
    x64_mov_rm(a, true, RCX, RBP, 152); // tag_len
    x64_lea_disp(a, RSI, RBP, 64);
    x64_mov_rm(a, true, R8, RBP, 144);  // expected tag_ptr
    x64_xor_rr(a, false, RAX, RAX);     // diff accumulator
    x64_bind(a, dec_cmp_loop);
    x64_load_disp8_zx(a, RDX, RSI, 0);
    x64_load_disp8_zx(a, R9, R8, 0);
    x64_xor_rr(a, false, RDX, R9);
    x64_or_rr(a, false, RAX, RDX);
    x64_add_ri(a, true, RSI, 1);
    x64_add_ri(a, true, R8, 1);
    x64_sub_ri(a, true, RCX, 1);
    x64_jcc(a, CC_NE, dec_cmp_loop);
    x64_test_rr(a, false, RAX, RAX);
    x64_jcc(a, CC_NE, dec_bad);
    x64_call(a, sub_ctr);
    x64_mov_ri32(a, RAX, 1);
    x64_jmp(a, finish_ret);

    x64_bind(a, dec_bad);
    x64_mov_rm(a, true, RDI, RBP, 96);  // data_ptr
    x64_mov_rm(a, true, RCX, RBP, 104); // data_len
    x64_xor_rr(a, false, RAX, RAX);
    a.code.append([0xf3, 0xaa]);        // rep stosb (zero data on auth failure)
    x64_xor_rr(a, false, RAX, RAX);     // return 0
    x64_jmp(a, finish_ret);

    // Stitched-decrypt exit wipes [RBP+160..415] (H1..H8, Hk_xor) before common wipe.
    x64_bind(a, finish_ret_stitch);
    x64_sse_op(a, 0x66, 0xef, 0, 0);
    for off in 10..26 { x64_movdqu_mr(a, RBP, (off as i32) * 16, 0); }

    x64_bind(a, finish_ret);
    // Zeroize all 16 XMM regs, [RBP+0..159], and all volatile GPRs (preserving return value in RAX).
    for r in 16 { x64_sse_op(a, 0x66, 0xef, r as! u8, r as! u8); }
    for off in 10 { x64_movdqu_mr(a, RBP, (off as i32) * 16, 0); }
    x64_xor_rr(a, false, RCX, RCX);
    x64_xor_rr(a, false, RDX, RDX);
    x64_xor_rr(a, false, RSI, RSI);
    x64_xor_rr(a, false, RDI, RDI);
    x64_xor_rr(a, false, R8, R8);
    x64_xor_rr(a, false, R9, R9);
    x64_xor_rr(a, false, R10, R10);
    x64_xor_rr(a, false, R11, R11);
    x64_add_ri(a, true, RSP, 416);
    x64_pop(a, RBP);
    x64_pop(a, RBX);
    host_return(a, 13, true);

    x64_bind(a, unavail);
    x64_mov_ri64(a, RAX, 0xffffffffffffffff); // -1 -> portable fallback
    host_return(a, 13, true);

    // --- Subroutine: 8-way (AVX/SSE) + 4-way + 1-way pipelined AES-NI CTR over data[0..data_len] ---
    x64_bind(a, sub_ctr);
    let ctr8_avx_256_init = x64_new_label(a);
    let ctr8_avx_256_loop = x64_new_label(a);
    let ctr8_avx_128_init = x64_new_label(a);
    let ctr8_avx_128_loop = x64_new_label(a);
    let ctr8_avx_gen_loop = x64_new_label(a);
    let ctr8_avx_extra = x64_new_label(a);
    let ctr8_loop = x64_new_label(a);
    let ctr8_rnd = x64_new_label(a);
    let ctr4_loop = x64_new_label(a);
    let ctr4_rnd = x64_new_label(a);
    let ctr1_loop = x64_new_label(a);
    let ctr_tail = x64_new_label(a);
    let ctr_tail_loop = x64_new_label(a);
    let ctr_done = x64_new_label(a);

    x64_mov_rm(a, true, RSI, RBP, 96);  // data_ptr
    x64_mov_rm(a, true, RCX, RBP, 104); // data_len
    x64_test_rr(a, true, RCX, RCX);
    x64_jcc(a, CC_E, ctr_done);
    x64_mov_rm(a, true, R8, RBP, 112);  // rk_ptr
    x64_mov_rm(a, true, R9, RBP, 120);  // rounds
    x64_movdqu_rip(a, 15, ro_ctr_swap); // xmm15 = ctr_swap
    x64_movdqu_rip(a, 14, ro_inc1);     // xmm14 = inc1
    x64_mov_rm(a, true, RAX, RBP, 136); // meta_ptr (J0 at +0)
    x64_movdqu_rm(a, 13, RAX, 0);       // xmm13 = J0
    x64_sse38_op(a, 0x00, 13, 15);      // pshufb -> LE dword[3]
    x64_sse_op(a, 0x66, 0xfe, 13, 14);  // paddd -> ctr = J0 + 1

    // CPUID-gated 3-operand VEX 128-bit AVX 8-way loop (bit 5 of GL_FEATURES).
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 32);
    x64_jcc(a, CC_E, ctr8_loop);
    x64_cmp_ri(a, true, RCX, 128);
    x64_jcc(a, CC_B, ctr4_loop);
    x64_cmp_ri(a, true, R9, 14);
    x64_jcc(a, CC_E, ctr8_avx_256_init);
    x64_cmp_ri(a, true, R9, 10);
    x64_jcc(a, CC_E, ctr8_avx_128_init);

    // Generic AVX 8-way loop (AES-192, rounds == 12)
    x64_bind(a, ctr8_avx_gen_loop);
    x64_cmp_ri(a, true, RCX, 128);
    x64_jcc(a, CC_B, ctr4_loop);
    for b in 8 {
        let r = b as! u8;
        dd_vex_rr(a, false, 2, 1, 0x00, r, 13, 15);      // vpshufb xmm_r, xmm13, xmm15
        dd_vex_rr(a, false, 1, 1, 0xfe, 13, 13, 14);     // vpaddd xmm13, xmm13, xmm14
    }
    dd_vex_rm(a, false, 1, 2, 0x6f, 12, 0, R8, 0);       // vmovdqu xmm12, [r8]
    for b in 8 { dd_vex_rr(a, false, 1, 1, 0xef, b as! u8, b as! u8, 12); }
    for k in 1..10 {
        dd_vex_rm(a, false, 1, 2, 0x6f, 12, 0, R8, (k as i32) * 16);
        for b in 8 { dd_vex_rr(a, false, 2, 1, 0xdc, b as! u8, b as! u8, 12); }
    }
    x64_lea_disp(a, RAX, R8, 160);
    x64_lea_disp(a, RDX, R9, -10);
    x64_bind(a, ctr8_avx_extra);
    dd_vex_rm(a, false, 1, 2, 0x6f, 12, 0, RAX, 0);
    for b in 8 { dd_vex_rr(a, false, 2, 1, 0xdc, b as! u8, b as! u8, 12); }
    x64_add_ri(a, true, RAX, 16);
    x64_sub_ri(a, true, RDX, 1);
    x64_jcc(a, CC_NE, ctr8_avx_extra);
    dd_vex_rm(a, false, 1, 2, 0x6f, 12, 0, RAX, 0);
    for b in 8 { dd_vex_rr(a, false, 2, 1, 0xdd, b as! u8, b as! u8, 12); }
    for b in 8 {
        let r = b as! u8;
        let disp = (b as i32) * 16;
        dd_vex_rm(a, false, 1, 1, 0xef, r, r, RSI, disp);
        dd_vex_rm(a, false, 1, 2, 0x7f, r, 0, RSI, disp);
    }
    x64_add_ri(a, true, RSI, 128);
    x64_sub_ri(a, true, RCX, 128);
    x64_jmp(a, ctr8_avx_gen_loop);

    // Dedicated branch-free AES-256 AVX 8-way loop with rk[0,1,13,14] pinned in xmm8..xmm11.
    x64_bind(a, ctr8_avx_256_init);
    dd_vex_rm(a, false, 1, 2, 0x6f, 8, 0, R8, 0);
    dd_vex_rm(a, false, 1, 2, 0x6f, 9, 0, R8, 16);
    dd_vex_rm(a, false, 1, 2, 0x6f, 10, 0, R8, 208);
    dd_vex_rm(a, false, 1, 2, 0x6f, 11, 0, R8, 224);
    x64_bind(a, ctr8_avx_256_loop);
    x64_cmp_ri(a, true, RCX, 128);
    x64_jcc(a, CC_B, ctr4_loop);
    for b in 8 {
        let r = b as! u8;
        dd_vex_rr(a, false, 2, 1, 0x00, r, 13, 15);
        dd_vex_rr(a, false, 1, 1, 0xfe, 13, 13, 14);
    }
    for b in 8 { dd_vex_rr(a, false, 1, 1, 0xef, b as! u8, b as! u8, 8); }
    for b in 8 { dd_vex_rr(a, false, 2, 1, 0xdc, b as! u8, b as! u8, 9); }
    for k in 2..13 {
        dd_vex_rm(a, false, 1, 2, 0x6f, 12, 0, R8, (k as i32) * 16);
        for b in 8 { dd_vex_rr(a, false, 2, 1, 0xdc, b as! u8, b as! u8, 12); }
    }
    for b in 8 { dd_vex_rr(a, false, 2, 1, 0xdc, b as! u8, b as! u8, 10); }
    for b in 8 { dd_vex_rr(a, false, 2, 1, 0xdd, b as! u8, b as! u8, 11); }
    for b in 8 {
        let r = b as! u8;
        let disp = (b as i32) * 16;
        dd_vex_rm(a, false, 1, 1, 0xef, r, r, RSI, disp);
        dd_vex_rm(a, false, 1, 2, 0x7f, r, 0, RSI, disp);
    }
    x64_add_ri(a, true, RSI, 128);
    x64_sub_ri(a, true, RCX, 128);
    x64_jmp(a, ctr8_avx_256_loop);

    // Dedicated branch-free AES-128 AVX 8-way loop with rk[0,1,9,10] pinned in xmm8..xmm11.
    x64_bind(a, ctr8_avx_128_init);
    dd_vex_rm(a, false, 1, 2, 0x6f, 8, 0, R8, 0);
    dd_vex_rm(a, false, 1, 2, 0x6f, 9, 0, R8, 16);
    dd_vex_rm(a, false, 1, 2, 0x6f, 10, 0, R8, 144);
    dd_vex_rm(a, false, 1, 2, 0x6f, 11, 0, R8, 160);
    x64_bind(a, ctr8_avx_128_loop);
    x64_cmp_ri(a, true, RCX, 128);
    x64_jcc(a, CC_B, ctr4_loop);
    for b in 8 {
        let r = b as! u8;
        dd_vex_rr(a, false, 2, 1, 0x00, r, 13, 15);
        dd_vex_rr(a, false, 1, 1, 0xfe, 13, 13, 14);
    }
    for b in 8 { dd_vex_rr(a, false, 1, 1, 0xef, b as! u8, b as! u8, 8); }
    for b in 8 { dd_vex_rr(a, false, 2, 1, 0xdc, b as! u8, b as! u8, 9); }
    for k in 2..9 {
        dd_vex_rm(a, false, 1, 2, 0x6f, 12, 0, R8, (k as i32) * 16);
        for b in 8 { dd_vex_rr(a, false, 2, 1, 0xdc, b as! u8, b as! u8, 12); }
    }
    for b in 8 { dd_vex_rr(a, false, 2, 1, 0xdc, b as! u8, b as! u8, 10); }
    for b in 8 { dd_vex_rr(a, false, 2, 1, 0xdd, b as! u8, b as! u8, 11); }
    for b in 8 {
        let r = b as! u8;
        let disp = (b as i32) * 16;
        dd_vex_rm(a, false, 1, 1, 0xef, r, r, RSI, disp);
        dd_vex_rm(a, false, 1, 2, 0x7f, r, 0, RSI, disp);
    }
    x64_add_ri(a, true, RSI, 128);
    x64_sub_ri(a, true, RCX, 128);
    x64_jmp(a, ctr8_avx_128_loop);

    // SSE 8-way loop (128 bytes per iteration)
    x64_bind(a, ctr8_loop);
    x64_cmp_ri(a, true, RCX, 128);
    x64_jcc(a, CC_B, ctr4_loop);
    for b in 8 {
        let r = b as! u8;
        x64_sse_op(a, 0x66, 0x6f, r, 13);
        x64_sse_op(a, 0x66, 0xfe, 13, 14);
    }
    for b in 8 { x64_sse38_op(a, 0x00, b as! u8, 15); }
    x64_movdqu_rm(a, 12, R8, 0);
    for b in 8 { x64_sse_op(a, 0x66, 0xef, b as! u8, 12); }
    x64_lea_disp(a, RAX, R8, 16);
    x64_lea_disp(a, RDX, R9, -1);
    x64_bind(a, ctr8_rnd);
    x64_movdqu_rm(a, 12, RAX, 0);
    for b in 8 { x64_sse38_op(a, 0xdc, b as! u8, 12); }
    x64_add_ri(a, true, RAX, 16);
    x64_sub_ri(a, true, RDX, 1);
    x64_jcc(a, CC_NE, ctr8_rnd);
    x64_movdqu_rm(a, 12, RAX, 0);
    for b in 8 { x64_sse38_op(a, 0xdd, b as! u8, 12); }
    for b in 4 {
        let r = b as! u8;
        let t = (b + 8) as! u8;
        let disp = (b as i32) * 16;
        x64_movdqu_rm(a, t, RSI, disp);
        x64_sse_op(a, 0x66, 0xef, r, t);
        x64_movdqu_mr(a, RSI, disp, r);
    }
    for b in 4 {
        let r = (b + 4) as! u8;
        let t = (b + 8) as! u8;
        let disp = ((b + 4) as i32) * 16;
        x64_movdqu_rm(a, t, RSI, disp);
        x64_sse_op(a, 0x66, 0xef, r, t);
        x64_movdqu_mr(a, RSI, disp, r);
    }
    x64_add_ri(a, true, RSI, 128);
    x64_sub_ri(a, true, RCX, 128);
    x64_jmp(a, ctr8_loop);

    // 4-way loop (64 bytes per iteration)
    x64_bind(a, ctr4_loop);
    x64_cmp_ri(a, true, RCX, 64);
    x64_jcc(a, CC_B, ctr1_loop);
    x64_sse_op(a, 0x66, 0x6f, 0, 13); x64_sse_op(a, 0x66, 0xfe, 13, 14);
    x64_sse_op(a, 0x66, 0x6f, 1, 13); x64_sse_op(a, 0x66, 0xfe, 13, 14);
    x64_sse_op(a, 0x66, 0x6f, 2, 13); x64_sse_op(a, 0x66, 0xfe, 13, 14);
    x64_sse_op(a, 0x66, 0x6f, 3, 13); x64_sse_op(a, 0x66, 0xfe, 13, 14);
    x64_sse38_op(a, 0x00, 0, 15);
    x64_sse38_op(a, 0x00, 1, 15);
    x64_sse38_op(a, 0x00, 2, 15);
    x64_sse38_op(a, 0x00, 3, 15);
    x64_movdqu_rm(a, 5, R8, 0);
    x64_sse_op(a, 0x66, 0xef, 0, 5);
    x64_sse_op(a, 0x66, 0xef, 1, 5);
    x64_sse_op(a, 0x66, 0xef, 2, 5);
    x64_sse_op(a, 0x66, 0xef, 3, 5);
    x64_lea_disp(a, RAX, R8, 16);
    x64_lea_disp(a, RDX, R9, -1);
    x64_bind(a, ctr4_rnd);
    x64_movdqu_rm(a, 5, RAX, 0);
    x64_sse38_op(a, 0xdc, 0, 5);
    x64_sse38_op(a, 0xdc, 1, 5);
    x64_sse38_op(a, 0xdc, 2, 5);
    x64_sse38_op(a, 0xdc, 3, 5);
    x64_add_ri(a, true, RAX, 16);
    x64_sub_ri(a, true, RDX, 1);
    x64_jcc(a, CC_NE, ctr4_rnd);
    x64_movdqu_rm(a, 5, RAX, 0);
    x64_sse38_op(a, 0xdd, 0, 5);
    x64_sse38_op(a, 0xdd, 1, 5);
    x64_sse38_op(a, 0xdd, 2, 5);
    x64_sse38_op(a, 0xdd, 3, 5);
    x64_movdqu_rm(a, 6, RSI, 0);  x64_sse_op(a, 0x66, 0xef, 0, 6); x64_movdqu_mr(a, RSI, 0, 0);
    x64_movdqu_rm(a, 7, RSI, 16); x64_sse_op(a, 0x66, 0xef, 1, 7); x64_movdqu_mr(a, RSI, 16, 1);
    x64_movdqu_rm(a, 8, RSI, 32); x64_sse_op(a, 0x66, 0xef, 2, 8); x64_movdqu_mr(a, RSI, 32, 2);
    x64_movdqu_rm(a, 9, RSI, 48); x64_sse_op(a, 0x66, 0xef, 3, 9); x64_movdqu_mr(a, RSI, 48, 3);
    x64_add_ri(a, true, RSI, 64);
    x64_sub_ri(a, true, RCX, 64);
    x64_jmp(a, ctr4_loop);

    // 1-way loop (16 bytes per iteration)
    x64_bind(a, ctr1_loop);
    x64_cmp_ri(a, true, RCX, 16);
    x64_jcc(a, CC_B, ctr_tail);
    x64_sse_op(a, 0x66, 0x6f, 0, 13);
    x64_sse_op(a, 0x66, 0xfe, 13, 14);
    x64_sse38_op(a, 0x00, 0, 15);
    dd_emit_aes_block(a, 0, 5);
    x64_movdqu_rm(a, 6, RSI, 0);
    x64_sse_op(a, 0x66, 0xef, 0, 6);
    x64_movdqu_mr(a, RSI, 0, 0);
    x64_add_ri(a, true, RSI, 16);
    x64_sub_ri(a, true, RCX, 16);
    x64_jmp(a, ctr1_loop);

    // Partial tail (1..15 bytes)
    x64_bind(a, ctr_tail);
    x64_test_rr(a, true, RCX, RCX);
    x64_jcc(a, CC_E, ctr_done);
    x64_sse_op(a, 0x66, 0x6f, 0, 13);
    x64_sse38_op(a, 0x00, 0, 15);
    dd_emit_aes_block(a, 0, 5);
    x64_movdqu_mr(a, RBP, 64, 0);
    x64_lea_disp(a, RDI, RBP, 64);
    x64_bind(a, ctr_tail_loop);
    x64_load_disp8_zx(a, RAX, RSI, 0);
    x64_load_disp8_zx(a, RDX, RDI, 0);
    x64_xor_rr(a, false, RAX, RDX);
    x64_store_disp8(a, RSI, 0, RAX);
    x64_add_ri(a, true, RSI, 1);
    x64_add_ri(a, true, RDI, 1);
    x64_sub_ri(a, true, RCX, 1);
    x64_jcc(a, CC_NE, ctr_tail_loop);
    x64_bind(a, ctr_done);
    x64_ret(a);

    // --- Subroutine: PCLMULQDQ GHASH(aad, data) ^ AES_Enc(J0) -> xmm0 ---
    x64_bind(a, sub_tag);
    let skip_h4 = x64_new_label(a);
    let data_ghash_done = x64_new_label(a);

    x64_mov_rm(a, true, R8, RBP, 112);  // rk_ptr
    x64_mov_rm(a, true, R9, RBP, 120);  // rounds
    x64_movdqu_rip(a, 15, ro_bswap);    // xmm15 = full bswap
    x64_movdqu_rip(a, 14, ro_poly);     // xmm14 = poly

    // Pre-shift H1 = bswap(h_be) << 1 mod poly into xmm13
    x64_mov_rm(a, true, RAX, RBP, 128); // h_ptr
    x64_movdqu_rm(a, 13, RAX, 0);       // h_be
    x64_sse38_op(a, 0x00, 13, 15);      // bswap(h_be)
    x64_sse_op(a, 0x66, 0x6f, 1, 13);
    x64_sse_shift_imm(a, 0x72, 4, 1, 31); // psrad xmm1, 31
    x64_pshufd(a, 1, 1, 0xff);          // broadcast sign bit
    x64_sse_op(a, 0x66, 0xdb, 1, 14);   // pand xmm1, poly
    x64_sse_op(a, 0x66, 0x6f, 2, 13);
    x64_sse_shift_imm(a, 0x73, 2, 2, 63); // psrlq xmm2, 63
    x64_sse_shift_imm(a, 0x73, 7, 2, 8);  // pslldq xmm2, 8
    x64_sse_shift_imm(a, 0x73, 6, 13, 1); // psllq xmm13, 1
    x64_sse_op(a, 0x66, 0xeb, 13, 2);   // por xmm13, xmm2
    x64_sse_op(a, 0x66, 0xef, 13, 1);   // pxor xmm13, xmm1 -> H1!

    x64_sse_op(a, 0x66, 0xef, 0, 0);    // Y = 0 in xmm0

    // GHASH AAD (1-way)
    x64_mov_rm(a, true, RSI, RBP, 80);  // aad_ptr
    x64_mov_rm(a, true, RCX, RBP, 88);  // aad_len
    dd_emit_ghash_slice(a, false);

    // GHASH data (4-way if data_len >= 256, else 1-way; avoids H2..H4 setup on small records)
    x64_mov_rm(a, true, RSI, RBP, 96);  // data_ptr
    x64_mov_rm(a, true, RCX, RBP, 104); // data_len
    x64_cmp_ri(a, true, RCX, 256);
    x64_jcc(a, CC_B, skip_h4);

    // Compute H2 (xmm12), H3 (xmm11), H4 (xmm10)
    x64_sse_op(a, 0x66, 0x6f, 12, 13);
    dd_emit_ghash_mul1(a, 12, 13, 14, 1, 2, 3, 4); // H2 = H1 * H1
    x64_sse_op(a, 0x66, 0x6f, 11, 12);
    dd_emit_ghash_mul1(a, 11, 13, 14, 1, 2, 3, 4); // H3 = H2 * H1
    x64_sse_op(a, 0x66, 0x6f, 10, 11);
    dd_emit_ghash_mul1(a, 10, 13, 14, 1, 2, 3, 4); // H4 = H3 * H1
    dd_emit_ghash_slice(a, true);
    x64_jmp(a, data_ghash_done);

    x64_bind(a, skip_h4);
    dd_emit_ghash_slice(a, false);

    x64_bind(a, data_ghash_done);
    // Final length block in reflected order: {lo64: data_len*8, hi64: aad_len*8}
    x64_mov_rm(a, true, RAX, RBP, 104); // data_len
    x64_shift_imm(a, true, 4, RAX, 3);  // data_bits = data_len * 8
    x64_mov_mr(a, true, RBP, 64, RAX);
    x64_mov_rm(a, true, RDX, RBP, 88);  // aad_len
    x64_shift_imm(a, true, 4, RDX, 3);  // aad_bits = aad_len * 8
    x64_mov_mr(a, true, RBP, 72, RDX);
    x64_movdqu_rm(a, 4, RBP, 64);
    x64_sse_op(a, 0x66, 0xef, 0, 4);
    dd_emit_ghash_mul1(a, 0, 13, 14, 1, 2, 3, 4);

    // Byte-reverse GHASH result back to standard big-endian, XOR with AES_Enc(J0)
    x64_sse38_op(a, 0x00, 0, 15);
    x64_sse_op(a, 0x66, 0x6f, 8, 0);    // save GHASH in xmm8
    x64_mov_rm(a, true, RAX, RBP, 136); // meta_ptr (J0 at +0)
    x64_movdqu_rm(a, 0, RAX, 0);        // load J0
    dd_emit_aes_block(a, 0, 5);         // xmm0 = AES_Enc(J0)
    x64_sse_op(a, 0x66, 0xef, 0, 8);    // xmm0 = tag!
    x64_ret(a);
}

fn dd_fast_dd_p256_mul(a: X64Asm&, fail: i64) {
    // CPUID-gated BMI2+ADX (with baseline fallback) 4x64-bit CIOS Montgomery
    // multiplication mod P-256 (public verification only).
    // Args: [RSP+48]=a_ptr, [RSP+40]=a_len, [RSP+32]=b_ptr, [RSP+24]=b_len, [RSP+16]=out_ptr, [RSP+8]=out_len
    // All three slices are u64[4] (len == 4 -> 32 bytes).
    let bad = x64_new_label(a);
    let mul_base = x64_new_label(a);
    let no_sub = x64_new_label(a);
    let mul_done = x64_new_label(a);
    x64_mov_rm(a, true, RAX, RSP, 40);
    x64_cmp_ri(a, true, RAX, 4);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 24);
    x64_cmp_ri(a, true, RAX, 4);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 8);
    x64_cmp_ri(a, true, RAX, 4);
    x64_jcc(a, CC_NE, bad);

    x64_mov_ri32(a, RCX, 32);
    x64_mov_rm(a, true, RDI, RSP, 48);  // a_ptr
    host_range(a, RDI, RCX, fail);
    x64_add_rr(a, true, RDI, R12);
    x64_mov_rm(a, true, RSI, RSP, 32);  // b_ptr
    host_range(a, RSI, RCX, fail);
    x64_add_rr(a, true, RSI, R12);
    x64_mov_rm(a, true, R8, RSP, 16);   // out_ptr
    host_range(a, R8, RCX, fail);
    x64_add_rr(a, true, R8, R12);

    x64_push(a, RBX);
    x64_push(a, RBP);
    x64_mov_rr(a, true, RBP, R8);       // RBP = out_ptr

    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 16);
    x64_jcc(a, CC_E, mul_base);
    x64_sub_ri(a, true, RSP, 16);
    x64_mov_ri64(a, RAX, 0xffffffff00000001);
    x64_mov_mr(a, true, RSP, 0, RAX);
    dd_emit_p256_mul_adx_body(a, RBP, RSP, 0);
    x64_add_ri(a, true, RSP, 16);
    x64_jmp(a, mul_done);

    x64_bind(a, mul_base);

    // Unroll all 4 CIOS rows: t0..t3 in R8..R11, t4 in RBX, t5 in RCX.
    for row in 4 {
        let adisp: i32 = (row as i32) * 8;
        if row == 0 {
            x64_mov_rm(a, true, RAX, RDI, 0);
            dd_mul_rm(a, RSI, 0);
            x64_mov_rr(a, true, R8, RAX);
            x64_mov_rr(a, true, R9, RDX);

            x64_mov_rm(a, true, RAX, RDI, 0);
            dd_mul_rm(a, RSI, 8);
            x64_add_rr(a, true, R9, RAX);
            x64_alu_ri(a, true, 2, RDX, 0); // adc rdx, 0
            x64_mov_rr(a, true, R10, RDX);

            x64_mov_rm(a, true, RAX, RDI, 0);
            dd_mul_rm(a, RSI, 16);
            x64_add_rr(a, true, R10, RAX);
            x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, R11, RDX);

            x64_mov_rm(a, true, RAX, RDI, 0);
            dd_mul_rm(a, RSI, 24);
            x64_add_rr(a, true, R11, RAX);
            x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RBX, RDX);
            x64_xor_rr(a, false, RCX, RCX);
        } else {
            // j = 0
            x64_mov_rm(a, true, RAX, RDI, adisp);
            dd_mul_rm(a, RSI, 0);
            x64_add_rr(a, true, R8, RAX);
            x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RCX, RDX);
            // j = 1
            x64_mov_rm(a, true, RAX, RDI, adisp);
            dd_mul_rm(a, RSI, 8);
            x64_add_rr(a, true, RAX, RCX);
            x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, R9, RAX);
            x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RCX, RDX);
            // j = 2
            x64_mov_rm(a, true, RAX, RDI, adisp);
            dd_mul_rm(a, RSI, 16);
            x64_add_rr(a, true, RAX, RCX);
            x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, R10, RAX);
            x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RCX, RDX);
            // j = 3
            x64_mov_rm(a, true, RAX, RDI, adisp);
            dd_mul_rm(a, RSI, 24);
            x64_add_rr(a, true, RAX, RCX);
            x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, R11, RAX);
            x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, RBX, RDX);
            x64_mov_ri32(a, RCX, 0);
            x64_alu_ri(a, true, 2, RCX, 0);
        }

        // Zero-multiply P-256 Montgomery reduction step (m = R8):
        //   (t5,t4,t3,t2,t1) += (m<<32)*2^0 + (m>>32)*2^64 + (m*2^64 + m - m*2^32)*2^128
        x64_mov_rr(a, true, RAX, R8);
        x64_shift_imm(a, true, 4, RAX, 32);   // rax = m << 32
        x64_mov_rr(a, true, RDX, R8);
        x64_shift_imm(a, true, 5, RDX, 32);   // rdx = m >> 32
        x64_add_rr(a, true, R9, RAX);
        x64_alu_rr(a, true, 0x11, R10, RDX);  // adc r10, rdx
        x64_alu_ri(a, true, 2, R11, 0);       // adc r11, 0
        x64_alu_ri(a, true, 2, RBX, 0);       // adc rbx, 0
        x64_alu_ri(a, true, 2, RCX, 0);       // adc rcx, 0

        x64_add_rr(a, true, R11, R8);
        x64_alu_rr(a, true, 0x11, RBX, R8);   // adc rbx, r8
        x64_alu_ri(a, true, 2, RCX, 0);       // adc rcx, 0

        x64_sub_rr(a, true, R11, RAX);
        x64_alu_rr(a, true, 0x19, RBX, RDX);  // sbb rbx, rdx
        x64_alu_ri(a, true, 3, RCX, 0);       // sbb rcx, 0

        // Shift down by 64 bits: (t0,t1,t2,t3,t4) = (t1,t2,t3,t4,t5)
        x64_mov_rr(a, true, R8, R9);
        x64_mov_rr(a, true, R9, R10);
        x64_mov_rr(a, true, R10, R11);
        x64_mov_rr(a, true, R11, RBX);
        x64_mov_rr(a, true, RBX, RCX);
    }

    // Conditional subtract P = [0xffffffffffffffff, 0x00000000ffffffff, 0, 0xffffffff00000001]
    x64_mov_ri64(a, RDI, 0x00000000ffffffff);
    x64_mov_ri64(a, RSI, 0xffffffff00000001);
    x64_mov_rr(a, true, RAX, R8);
    x64_alu_ri(a, true, 5, RAX, -1);          // sub rax, -1 (0xffffffffffffffff)
    x64_mov_rr(a, true, RDX, R9);
    x64_alu_rr(a, true, 0x19, RDX, RDI);      // sbb rdx, P1
    x64_mov_rr(a, true, RCX, R10);
    x64_alu_ri(a, true, 3, RCX, 0);           // sbb rcx, 0
    x64_mov_rr(a, true, RDI, R11);
    x64_alu_rr(a, true, 0x19, RDI, RSI);      // sbb rdi, P3
    x64_alu_ri(a, true, 3, RBX, 0);           // sbb rbx, 0 (CF=1 iff val < P)
    x64_jcc(a, CC_B, no_sub);
    x64_mov_rr(a, true, R8, RAX);
    x64_mov_rr(a, true, R9, RDX);
    x64_mov_rr(a, true, R10, RCX);
    x64_mov_rr(a, true, R11, RDI);
    x64_bind(a, no_sub);

    x64_mov_mr(a, true, RBP, 0, R8);
    x64_mov_mr(a, true, RBP, 8, R9);
    x64_mov_mr(a, true, RBP, 16, R10);
    x64_mov_mr(a, true, RBP, 24, R11);

    x64_bind(a, mul_done);
    x64_pop(a, RBP);
    x64_pop(a, RBX);
    x64_mov_ri32(a, RAX, 1);
    host_return(a, 6, true);

    x64_bind(a, bad);
    x64_xor_rr(a, false, RAX, RAX);
    host_return(a, 6, true);
    return;
}

fn dd_fast_dd_p256_shamir(a: X64Asm&, fail: i64) {
    // Baseline x86-64 public-only P-256 Shamir's trick: R = u1*G + u2*Q in Jacobian coords.
    // Strictly public verification inputs only (never called for signing or ECDH).
    // Args: [RSP+64]=wnaf_ptr, [RSP+56]=wnaf_len (514),
    //       [RSP+48]=gtbl_ptr, [RSP+40]=gtbl_len (128 u64 = 1024B),
    //       [RSP+32]=qpt_ptr,  [RSP+24]=qpt_len  (8 u64 = 64B),
    //       [RSP+16]=out_ptr,  [RSP+8]=out_len   (8 u64 = 64B)
    let bad = x64_new_label(a);
    let bad_pop = x64_new_label(a);
    let main_loop = x64_new_label(a);
    let chk_d1_neg = x64_new_label(a);
    let do_d2 = x64_new_label(a);
    let chk_d2_neg1 = x64_new_label(a);
    let chk_d2_pos = x64_new_label(a);
    let chk_d2_neg = x64_new_label(a);
    let next_bit = x64_new_label(a);
    let finish = x64_new_label(a);

    let sub_mul = x64_new_label(a);
    let sub_sqr = x64_new_label(a);
    let sub_add = x64_new_label(a);
    let sub_sub = x64_new_label(a);
    let sub_dbl = x64_new_label(a);
    let sub_dbl2 = x64_new_label(a);
    let sub_dbl3 = x64_new_label(a);
    let sub_tri = x64_new_label(a);
    let sub_neg = x64_new_label(a);
    let sub_pt_dbl = x64_new_label(a);
    let sub_pt_madd = x64_new_label(a);
    let sub_pt_add = x64_new_label(a);

    // Validate slice lengths
    x64_mov_rm(a, true, RAX, RSP, 56);
    x64_cmp_ri(a, true, RAX, 514);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 40);
    x64_cmp_ri(a, true, RAX, 128);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 24);
    x64_cmp_ri(a, true, RAX, 8);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 8);
    x64_cmp_ri(a, true, RAX, 8);
    x64_jcc(a, CC_NE, bad);

    // Bounds-check all 4 guest ranges -> host pointers in RDI, RSI, R8, R9
    x64_mov_rm(a, true, RDI, RSP, 64);
    x64_mov_ri32(a, RCX, 514);
    host_range(a, RDI, RCX, fail);
    x64_add_rr(a, true, RDI, R12);

    x64_mov_rm(a, true, RSI, RSP, 48);
    x64_mov_ri32(a, RCX, 1024);
    host_range(a, RSI, RCX, fail);
    x64_add_rr(a, true, RSI, R12);

    x64_mov_rm(a, true, R8, RSP, 32);
    x64_mov_ri32(a, RCX, 64);
    host_range(a, R8, RCX, fail);
    x64_add_rr(a, true, R8, R12);

    x64_mov_rm(a, true, R9, RSP, 16);
    x64_mov_ri32(a, RCX, 64);
    host_range(a, R9, RCX, fail);
    x64_add_rr(a, true, R9, R12);

    // Save callee-saved regs and set up 1280-byte L1-hot stack frame at RBP
    x64_push(a, RBX);
    x64_push(a, RBP);
    x64_push(a, R13);
    x64_push(a, R14);
    x64_sub_ri(a, true, RSP, 1280);
    x64_mov_rr(a, true, RBP, RSP);

    x64_mov_mr(a, true, RBP, 1088, RDI); // wnaf_ptr
    x64_mov_mr(a, true, RBP, 1096, RSI); // gtbl_ptr
    x64_mov_mr(a, true, RBP, 1104, R8);  // qpt_ptr
    x64_mov_mr(a, true, RBP, 1112, R9);  // out_ptr

    // Store Montgomery FE_ONE at [RBP+1144..1175] and P3 at [RBP+1176..1183]
    x64_mov_ri64(a, RAX, 0x0000000000000001); x64_mov_mr(a, true, RBP, 1144, RAX);
    x64_mov_ri64(a, RAX, 0xffffffff00000000); x64_mov_mr(a, true, RBP, 1152, RAX);
    x64_mov_ri64(a, RAX, 0xffffffffffffffff); x64_mov_mr(a, true, RBP, 1160, RAX);
    x64_mov_ri64(a, RAX, 0x00000000fffffffe); x64_mov_mr(a, true, RBP, 1168, RAX);
    x64_mov_ri64(a, RAX, 0xffffffff00000001); x64_mov_mr(a, true, RBP, 1176, RAX);

    // Initialize acc = infinity (zero [RBP+0..96])
    x64_sse_op(a, 0x66, 0xef, 0, 0);
    for off in [0, 16, 32, 48, 64, 80] { x64_movdqu_mr(a, RBP, off as i32, 0); }

    // Build Q table: Q2 = 2Q ([RBP+992]), Q_tbl[1] = 3Q ([RBP+704]),
    //                Q_tbl[2] = 5Q ([RBP+800]), Q_tbl[3] = 7Q ([RBP+896])
    // Q2 = (Qx, Qy, FE_ONE), then sub_pt_dbl(Q2)
    dd_copy32(a, RBP, 992, R8, 0);
    dd_copy32(a, RBP, 1024, R8, 32);
    dd_copy32(a, RBP, 1056, RBP, 1144);
    x64_lea_disp(a, R14, RBP, 992);
    x64_call(a, sub_pt_dbl);

    // Q_tbl[1] = 3Q = Q2 + affine(Q)
    dd_copy96(a, RBP, 704, RBP, 992);
    x64_mov_rm(a, true, RAX, RBP, 1104); // qpt_ptr
    x64_mov_mr(a, true, RBP, 1128, RAX);
    x64_lea_disp(a, RDX, RAX, 32);
    x64_mov_mr(a, true, RBP, 1136, RDX);
    x64_lea_disp(a, R14, RBP, 704);
    x64_call(a, sub_pt_madd);

    // Q_tbl[2] = 5Q = 3Q + Q2
    dd_copy96(a, RBP, 800, RBP, 704);
    x64_lea_disp(a, RAX, RBP, 992);
    x64_mov_mr(a, true, RBP, 1128, RAX);
    x64_lea_disp(a, RDX, RBP, 1024);
    x64_mov_mr(a, true, RBP, 1136, RDX);
    x64_lea_disp(a, R14, RBP, 800);
    x64_call(a, sub_pt_add);

    // Q_tbl[3] = 7Q = 5Q + Q2
    dd_copy96(a, RBP, 896, RBP, 800);
    x64_lea_disp(a, RAX, RBP, 992);
    x64_mov_mr(a, true, RBP, 1128, RAX);
    x64_lea_disp(a, RDX, RBP, 1024);
    x64_mov_mr(a, true, RBP, 1136, RDX);
    x64_lea_disp(a, R14, RBP, 896);
    x64_call(a, sub_pt_add);

    // Main Shamir loop: scan down from i = 256 to highest nonzero digit, R14 = RBP (acc).
    x64_mov_rr(a, true, R14, RBP);
    x64_mov_rm(a, true, RDX, RBP, 1088);
    x64_mov_ri32(a, RAX, 256);
    let skip_top = x64_new_label(a);
    let top_found = x64_new_label(a);
    let shamir_done = x64_new_label(a);
    x64_bind(a, skip_top);
    x64_load_idx8_zx(a, RCX, RDX, RAX);
    x64_test_rr(a, false, RCX, RCX);
    x64_jcc(a, CC_NE, top_found);
    x64_lea_disp(a, RSI, RDX, 257);
    x64_load_idx8_zx(a, RCX, RSI, RAX);
    x64_test_rr(a, false, RCX, RCX);
    x64_jcc(a, CC_NE, top_found);
    x64_sub_ri(a, true, RAX, 1);
    x64_jcc(a, CC_GE, skip_top);
    x64_jmp(a, shamir_done);

    x64_bind(a, top_found);
    x64_mov_mr(a, true, RBP, 1120, RAX);

    x64_bind(a, main_loop);
    // Double acc (no-op when acc.z == 0)
    x64_call(a, sub_pt_dbl);

    // Check d1 = wnaf[i] (u8: 0, odd 1..31, or 256-(1..31))
    x64_mov_rm(a, true, RDX, RBP, 1088);
    x64_alu_rm(a, true, 0x03, RDX, RBP, 1120);
    x64_load_disp8_zx(a, RAX, RDX, 0);
    x64_test_rr(a, false, RAX, RAX);
    x64_jcc(a, CC_E, do_d2);
    x64_cmp_ri(a, false, RAX, 128);
    x64_jcc(a, CC_AE, chk_d1_neg);
    // Positive d1 in 1..31: idx = (d1 - 1) >> 1
    x64_sub_ri(a, true, RAX, 1);
    x64_shift_imm(a, true, 5, RAX, 1);
    x64_cmp_ri(a, true, RAX, 16);
    x64_jcc(a, CC_AE, bad_pop);
    x64_shift_imm(a, true, 4, RAX, 5); // idx * 32
    x64_alu_rm(a, true, 0x03, RAX, RBP, 1096); // gtbl + idx*32
    x64_mov_mr(a, true, RBP, 1128, RAX);
    x64_lea_disp(a, RDX, RAX, 512);
    x64_mov_mr(a, true, RBP, 1136, RDX);
    x64_call(a, sub_pt_madd);
    x64_jmp(a, do_d2);

    x64_bind(a, chk_d1_neg);
    // Negative d1: mag = 256 - d1
    x64_mov_ri32(a, RCX, 256);
    x64_sub_rr(a, true, RCX, RAX);
    x64_sub_ri(a, true, RCX, 1);
    x64_shift_imm(a, true, 5, RCX, 1);
    x64_cmp_ri(a, true, RCX, 16);
    x64_jcc(a, CC_AE, bad_pop);
    x64_shift_imm(a, true, 4, RCX, 5); // idx * 32
    x64_alu_rm(a, true, 0x03, RCX, RBP, 1096);
    x64_mov_mr(a, true, RBP, 1128, RCX);
    x64_lea_disp(a, RDI, RCX, 512);    // gy_ptr
    x64_lea_disp(a, R13, RBP, 576);    // neg_y
    x64_call(a, sub_neg);
    x64_lea_disp(a, RDX, RBP, 576);
    x64_mov_mr(a, true, RBP, 1136, RDX);
    x64_call(a, sub_pt_madd);

    // Check d2 = wnaf[257 + i]
    x64_bind(a, do_d2);
    x64_mov_rm(a, true, RDX, RBP, 1088);
    x64_alu_rm(a, true, 0x03, RDX, RBP, 1120);
    x64_load_disp8_zx(a, RAX, RDX, 257);
    x64_test_rr(a, false, RAX, RAX);
    x64_jcc(a, CC_E, next_bit);
    x64_cmp_ri(a, false, RAX, 1);
    x64_jcc(a, CC_NE, chk_d2_neg1);
    // d2 == +1 -> mixed add affine Q
    x64_mov_rm(a, true, RAX, RBP, 1104);
    x64_mov_mr(a, true, RBP, 1128, RAX);
    x64_lea_disp(a, RDX, RAX, 32);
    x64_mov_mr(a, true, RBP, 1136, RDX);
    x64_call(a, sub_pt_madd);
    x64_jmp(a, next_bit);

    x64_bind(a, chk_d2_neg1);
    x64_cmp_ri(a, false, RAX, 255);
    x64_jcc(a, CC_NE, chk_d2_pos);
    // d2 == -1 -> mixed add affine (Qx, -Qy)
    x64_mov_rm(a, true, RAX, RBP, 1104);
    x64_mov_mr(a, true, RBP, 1128, RAX);
    x64_lea_disp(a, RDI, RAX, 32);
    x64_lea_disp(a, R13, RBP, 576);
    x64_call(a, sub_neg);
    x64_lea_disp(a, RDX, RBP, 576);
    x64_mov_mr(a, true, RBP, 1136, RDX);
    x64_call(a, sub_pt_madd);
    x64_jmp(a, next_bit);

    x64_bind(a, chk_d2_pos);
    x64_cmp_ri(a, false, RAX, 128);
    x64_jcc(a, CC_AE, chk_d2_neg);
    // d2 in {3, 5, 7}: idx = (d2 - 1) >> 1 in {1, 2, 3}, offset = 608 + idx*96
    x64_sub_ri(a, true, RAX, 1);
    x64_shift_imm(a, true, 5, RAX, 1);
    x64_cmp_ri(a, true, RAX, 4);
    x64_jcc(a, CC_AE, bad_pop);
    x64_mov_rr(a, true, RDX, RAX);
    x64_shift_imm(a, true, 4, RAX, 1);
    x64_add_rr(a, true, RAX, RDX);     // idx * 3
    x64_shift_imm(a, true, 4, RAX, 5); // idx * 96
    x64_lea_disp(a, RDX, RBP, 608);
    x64_add_rr(a, true, RAX, RDX);     // q_ptr
    x64_mov_mr(a, true, RBP, 1128, RAX);
    x64_lea_disp(a, RDX, RAX, 32);     // qy_ptr
    x64_mov_mr(a, true, RBP, 1136, RDX);
    x64_call(a, sub_pt_add);
    x64_jmp(a, next_bit);

    x64_bind(a, chk_d2_neg);
    // d2 in {-3, -5, -7}: mag = 256 - d2
    x64_mov_ri32(a, RCX, 256);
    x64_sub_rr(a, true, RCX, RAX);
    x64_sub_ri(a, true, RCX, 1);
    x64_shift_imm(a, true, 5, RCX, 1);
    x64_cmp_ri(a, true, RCX, 4);
    x64_jcc(a, CC_AE, bad_pop);
    x64_mov_rr(a, true, RDX, RCX);
    x64_shift_imm(a, true, 4, RCX, 1);
    x64_add_rr(a, true, RCX, RDX);     // idx * 3
    x64_shift_imm(a, true, 4, RCX, 5); // idx * 96
    x64_lea_disp(a, RDX, RBP, 608);
    x64_add_rr(a, true, RCX, RDX);     // q_ptr
    x64_mov_mr(a, true, RBP, 1128, RCX);
    x64_lea_disp(a, RDI, RCX, 32);
    x64_lea_disp(a, R13, RBP, 576);
    x64_call(a, sub_neg);
    x64_lea_disp(a, RDX, RBP, 576);
    x64_mov_mr(a, true, RBP, 1136, RDX);
    x64_call(a, sub_pt_add);

    x64_bind(a, next_bit);
    x64_mov_rm(a, true, RAX, RBP, 1120);
    x64_sub_ri(a, true, RAX, 1);
    x64_mov_mr(a, true, RBP, 1120, RAX);
    x64_jcc(a, CC_GE, main_loop);

    x64_bind(a, shamir_done);
    // Copy acc.x ([RBP+0]) and acc.z ([RBP+64]) to out_ptr
    x64_mov_rm(a, true, RDX, RBP, 1112);
    dd_copy32(a, RDX, 0, RBP, 0);
    dd_copy32(a, RDX, 32, RBP, 64);
    x64_mov_ri32(a, RAX, 1);
    x64_jmp(a, finish);

    x64_bind(a, bad_pop);
    x64_xor_rr(a, false, RAX, RAX);

    x64_bind(a, finish);
    x64_add_ri(a, true, RSP, 1280);
    x64_pop(a, R14);
    x64_pop(a, R13);
    x64_pop(a, RBP);
    x64_pop(a, RBX);
    host_return(a, 8, true);

    x64_bind(a, bad);
    x64_xor_rr(a, false, RAX, RAX);
    host_return(a, 8, true);

    // --- Subroutines for dd_p256_shamir ---
    // 1. sub_mul: [R13] = [RDI] * [RSI] * R^-1 mod P (straight-line BMI2+ADX fall-through)
    let sub_mul_base = x64_new_label(a);
    let sub_sqr_base = x64_new_label(a);
    x64_bind(a, sub_mul);
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 16);
    x64_jcc(a, CC_E, sub_mul_base);
    dd_emit_p256_mul_adx_body(a, R13, RBP, 1176);
    x64_ret(a);
    x64_bind(a, sub_mul_base);
    dd_emit_p256_mul_body(a, R13);
    x64_ret(a);

    // 1b. sub_sqr: [R13] = [RDI]^2 * R^-1 mod P (straight-line BMI2+ADX fall-through)
    x64_bind(a, sub_sqr);
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 16);
    x64_jcc(a, CC_E, sub_sqr_base);
    dd_emit_p256_sqr_adx_body(a, R13);
    x64_ret(a);
    x64_bind(a, sub_sqr_base);
    dd_emit_p256_sqr_body(a, R13);
    x64_ret(a);

    // 2. sub_add: [R13] = ([RDI] + [RSI]) mod P
    x64_bind(a, sub_add);
    dd_emit_p256_add_body(a, R13);
    x64_ret(a);

    // 3. sub_sub: [R13] = ([RDI] - [RSI]) mod P
    x64_bind(a, sub_sub);
    dd_emit_p256_sub_body(a, R13);
    x64_ret(a);

    // 3b. sub_dbl / sub_dbl2 / sub_dbl3 / sub_tri: register-only 2x, 4x, 8x, 3x mod P
    x64_bind(a, sub_dbl);
    dd_emit_p256_dbln_body(a, R13, 1);
    x64_ret(a);
    x64_bind(a, sub_dbl2);
    dd_emit_p256_dbln_body(a, R13, 2);
    x64_ret(a);
    x64_bind(a, sub_dbl3);
    dd_emit_p256_dbln_body(a, R13, 3);
    x64_ret(a);
    x64_bind(a, sub_tri);
    dd_emit_p256_tri_body(a, R13);
    x64_ret(a);

    // 4. sub_neg: [R13] = (-[RDI]) mod P
    x64_bind(a, sub_neg);
    dd_emit_p256_neg_body(a, R13);
    x64_ret(a);

    // 5. sub_pt_dbl(R14 = p_ptr): exact dbl-2001-b for a = -3
    x64_bind(a, sub_pt_dbl);
    let dbl_inf = x64_new_label(a);
    dd_emit_is_zero32(a, R14, 64);
    x64_jcc(a, CC_E, dbl_inf);
    dd_emit_is_zero32(a, R14, 32);
    x64_jcc(a, CC_E, dbl_inf);
    // t0=z^2, t1=y^2, t2=x*t1, t3=x-t0, t4=x+t0, t5=3*(t3*t4)
    dd_call_un(a, sub_sqr, R14, 64, RBP, 96);
    dd_call_un(a, sub_sqr, R14, 32, RBP, 128);
    dd_call_bin(a, sub_mul, R14, 0, RBP, 128, RBP, 160);
    dd_call_bin(a, sub_sub, R14, 0, RBP, 96, RBP, 192);
    dd_call_bin(a, sub_add, R14, 0, RBP, 96, RBP, 224);
    dd_call_bin(a, sub_mul, RBP, 192, RBP, 224, RBP, 256);
    dd_call_un(a, sub_tri, RBP, 256, RBP, 256);
    // x3=t5^2, t4=4*t2, t3=2*t4 (=8*t2), x3=x3-t3
    dd_call_un(a, sub_sqr, RBP, 256, RBP, 480);
    dd_call_un(a, sub_dbl2, RBP, 160, RBP, 224);
    dd_call_un(a, sub_dbl, RBP, 224, RBP, 192);
    dd_call_bin(a, sub_sub, RBP, 480, RBP, 192, RBP, 480);
    // t6=y+z, z3=t6^2, z3=z3-t1, z3=z3-t0
    dd_call_bin(a, sub_add, R14, 32, R14, 64, RBP, 288);
    dd_call_un(a, sub_sqr, RBP, 288, RBP, 544);
    dd_call_bin(a, sub_sub, RBP, 544, RBP, 128, RBP, 544);
    dd_call_bin(a, sub_sub, RBP, 544, RBP, 96, RBP, 544);
    // t3=t4-x3, y3=t5*t3, t3=8*(t1^2), y3=y3-t3
    dd_call_bin(a, sub_sub, RBP, 224, RBP, 480, RBP, 192);
    dd_call_bin(a, sub_mul, RBP, 256, RBP, 192, RBP, 512);
    dd_call_un(a, sub_sqr, RBP, 128, RBP, 192);
    dd_call_un(a, sub_dbl3, RBP, 192, RBP, 192);
    dd_call_bin(a, sub_sub, RBP, 512, RBP, 192, RBP, 512);
    dd_copy96(a, R14, 0, RBP, 480);
    x64_ret(a);
    x64_bind(a, dbl_inf);
    dd_zero32(a, R14, 64);
    x64_ret(a);

    // 6. sub_pt_madd(R14 = p_ptr, [RBP+1128]=qx, [RBP+1136]=qy): exact madd-2007-bl
    x64_bind(a, sub_pt_madd);
    let madd_p_inf = x64_new_label(a);
    let madd_t4_nz = x64_new_label(a);
    dd_emit_is_zero32(a, R14, 64);
    x64_jcc(a, CC_E, madd_p_inf);
    // t0 = p.z^2
    dd_call_un(a, sub_sqr, R14, 64, RBP, 96);
    // t1 = qx * t0
    x64_mov_rm(a, true, RDI, RBP, 1128);
    x64_lea_disp(a, RSI, RBP, 96);
    x64_lea_disp(a, R13, RBP, 128);
    x64_call(a, sub_mul);
    // t3 = qy * p.z
    x64_mov_rm(a, true, RDI, RBP, 1136);
    x64_lea_disp(a, RSI, R14, 64);
    x64_lea_disp(a, R13, RBP, 192);
    x64_call(a, sub_mul);
    // t2 = t3 * t0; t4 = t1 - p.x; t3 = t2 - p.y; t5 = 2 * t3
    dd_call_bin(a, sub_mul, RBP, 192, RBP, 96, RBP, 160);
    dd_call_bin(a, sub_sub, RBP, 128, R14, 0, RBP, 224);
    dd_call_bin(a, sub_sub, RBP, 160, R14, 32, RBP, 192);
    dd_call_un(a, sub_dbl, RBP, 192, RBP, 256);
    // if t4 == 0: if t5 == 0 -> sub_pt_dbl, else p.z = 0; ret
    dd_emit_is_zero32(a, RBP, 224);
    x64_jcc(a, CC_NE, madd_t4_nz);
    dd_emit_is_zero32(a, RBP, 256);
    x64_jcc(a, CC_E, sub_pt_dbl);
    dd_zero32(a, R14, 64);
    x64_ret(a);

    x64_bind(a, madd_t4_nz);
    // t6=t4^2, t7=4*t6, t8=t4*t7, t9=p.x*t7
    dd_call_un(a, sub_sqr, RBP, 224, RBP, 288);
    dd_call_un(a, sub_dbl2, RBP, 288, RBP, 320);
    dd_call_bin(a, sub_mul, RBP, 224, RBP, 320, RBP, 352);
    dd_call_bin(a, sub_mul, R14, 0, RBP, 320, RBP, 384);
    // x3=t5^2 - t8 - 2*t9
    dd_call_un(a, sub_sqr, RBP, 256, RBP, 480);
    dd_call_bin(a, sub_sub, RBP, 480, RBP, 352, RBP, 480);
    dd_call_un(a, sub_dbl, RBP, 384, RBP, 192);
    dd_call_bin(a, sub_sub, RBP, 480, RBP, 192, RBP, 480);
    // t3=t9-x3, y3=t5*t3 - 2*(p.y*t8)
    dd_call_bin(a, sub_sub, RBP, 384, RBP, 480, RBP, 192);
    dd_call_bin(a, sub_mul, RBP, 256, RBP, 192, RBP, 512);
    dd_call_bin(a, sub_mul, R14, 32, RBP, 352, RBP, 416);
    dd_call_un(a, sub_dbl, RBP, 416, RBP, 416);
    dd_call_bin(a, sub_sub, RBP, 512, RBP, 416, RBP, 512);
    // t3=p.z+t4, z3=t3^2 - t0 - t6
    dd_call_bin(a, sub_add, R14, 64, RBP, 224, RBP, 192);
    dd_call_un(a, sub_sqr, RBP, 192, RBP, 544);
    dd_call_bin(a, sub_sub, RBP, 544, RBP, 96, RBP, 544);
    dd_call_bin(a, sub_sub, RBP, 544, RBP, 288, RBP, 544);
    dd_copy96(a, R14, 0, RBP, 480);
    x64_ret(a);

    x64_bind(a, madd_p_inf);
    x64_mov_rm(a, true, RAX, RBP, 1128);
    dd_copy32(a, R14, 0, RAX, 0);
    x64_mov_rm(a, true, RAX, RBP, 1136);
    dd_copy32(a, R14, 32, RAX, 0);
    dd_copy32(a, R14, 64, RBP, 1144); // FE_ONE
    x64_ret(a);

    // 7. sub_pt_add(R14 = p_ptr, [RBP+1128]=q_ptr, [RBP+1136]=qy_ptr): exact add-2007-bl
    x64_bind(a, sub_pt_add);
    let add_p_inf = x64_new_label(a);
    let add_ret = x64_new_label(a);
    let add_t6_nz = x64_new_label(a);
    dd_emit_is_zero32(a, R14, 64);
    x64_jcc(a, CC_E, add_p_inf);
    x64_mov_rm(a, true, RDX, RBP, 1128);
    dd_emit_is_zero32(a, RDX, 64);
    x64_jcc(a, CC_E, add_ret);
    // t0 = p.z^2
    dd_call_un(a, sub_sqr, R14, 64, RBP, 96);
    // t1 = q.z^2
    x64_mov_rm(a, true, RDI, RBP, 1128);
    x64_add_ri(a, true, RDI, 64);
    x64_lea_disp(a, R13, RBP, 128);
    x64_call(a, sub_sqr);
    // t2 = p.x * t1
    dd_call_bin(a, sub_mul, R14, 0, RBP, 128, RBP, 160);
    // t3 = q.x * t0
    x64_mov_rm(a, true, RDI, RBP, 1128);
    x64_lea_disp(a, RSI, RBP, 96);
    x64_lea_disp(a, R13, RBP, 192);
    x64_call(a, sub_mul);
    // t10 = p.y * q.z; t4 = t10 * t1
    x64_lea_disp(a, RDI, R14, 32);
    x64_mov_rm(a, true, RSI, RBP, 1128);
    x64_add_ri(a, true, RSI, 64);
    x64_lea_disp(a, R13, RBP, 416);
    x64_call(a, sub_mul);
    dd_call_bin(a, sub_mul, RBP, 416, RBP, 128, RBP, 224);
    // t10 = qy * p.z; t5 = t10 * t0
    x64_mov_rm(a, true, RDI, RBP, 1136);
    x64_lea_disp(a, RSI, R14, 64);
    x64_lea_disp(a, R13, RBP, 416);
    x64_call(a, sub_mul);
    dd_call_bin(a, sub_mul, RBP, 416, RBP, 96, RBP, 256);
    // t6 = t3 - t2; t10 = t5 - t4; t7 = 2 * t10
    dd_call_bin(a, sub_sub, RBP, 192, RBP, 160, RBP, 288);
    dd_call_bin(a, sub_sub, RBP, 256, RBP, 224, RBP, 416);
    dd_call_un(a, sub_dbl, RBP, 416, RBP, 320);
    // if t6 == 0: if t7 == 0 -> sub_pt_dbl, else p.z = 0; ret
    dd_emit_is_zero32(a, RBP, 288);
    x64_jcc(a, CC_NE, add_t6_nz);
    dd_emit_is_zero32(a, RBP, 320);
    x64_jcc(a, CC_E, sub_pt_dbl);
    dd_zero32(a, R14, 64);
    x64_ret(a);

    x64_bind(a, add_t6_nz);
    // t10=2*t6, t8=t10^2, t9=t6*t8, t11=t2*t8
    dd_call_un(a, sub_dbl, RBP, 288, RBP, 416);
    dd_call_un(a, sub_sqr, RBP, 416, RBP, 352);
    dd_call_bin(a, sub_mul, RBP, 288, RBP, 352, RBP, 384);
    dd_call_bin(a, sub_mul, RBP, 160, RBP, 352, RBP, 448);
    // x3=t7^2 - t9 - 2*t11
    dd_call_un(a, sub_sqr, RBP, 320, RBP, 480);
    dd_call_bin(a, sub_sub, RBP, 480, RBP, 384, RBP, 480);
    dd_call_un(a, sub_dbl, RBP, 448, RBP, 416);
    dd_call_bin(a, sub_sub, RBP, 480, RBP, 416, RBP, 480);
    // t10=t11-x3, y3=t7*t10 - 2*(t4*t9)
    dd_call_bin(a, sub_sub, RBP, 448, RBP, 480, RBP, 416);
    dd_call_bin(a, sub_mul, RBP, 320, RBP, 416, RBP, 512);
    dd_call_bin(a, sub_mul, RBP, 224, RBP, 384, RBP, 416);
    dd_call_un(a, sub_dbl, RBP, 416, RBP, 416);
    dd_call_bin(a, sub_sub, RBP, 512, RBP, 416, RBP, 512);
    // t10=p.z+q.z, t8=t10^2 - t0 - t1, z3=t8*t6
    x64_lea_disp(a, RDI, R14, 64);
    x64_mov_rm(a, true, RSI, RBP, 1128);
    x64_add_ri(a, true, RSI, 64);
    x64_lea_disp(a, R13, RBP, 416);
    x64_call(a, sub_add);
    dd_call_un(a, sub_sqr, RBP, 416, RBP, 352);
    dd_call_bin(a, sub_sub, RBP, 352, RBP, 96, RBP, 352);
    dd_call_bin(a, sub_sub, RBP, 352, RBP, 128, RBP, 352);
    dd_call_bin(a, sub_mul, RBP, 352, RBP, 288, RBP, 544);
    dd_copy96(a, R14, 0, RBP, 480);
    x64_ret(a);

    x64_bind(a, add_p_inf);
    x64_mov_rm(a, true, RAX, RBP, 1128);
    dd_copy32(a, R14, 0, RAX, 0);
    dd_copy32(a, R14, 64, RAX, 64);
    x64_mov_rm(a, true, RAX, RBP, 1136);
    dd_copy32(a, R14, 32, RAX, 0);
    x64_bind(a, add_ret);
    x64_ret(a);
    return;
}

fn dd_fast_dd_sha256_blocks(a: X64Asm&, fail: i64) {
    // CPUID-gated constant-time SHA-NI SHA-256 multi-block compression.
    // Args: [RSP+48]=h_ptr, [RSP+40]=h_len (8 u32 = 32B),
    //       [RSP+32]=data_ptr, [RSP+24]=data_len (multiple of 64, >= 64),
    //       [RSP+16]=k_ptr, [RSP+8]=k_len (64 u32 = 256B)
    // Returns 1 on success, 0 if CPU lacks SHA-NI+SSSE3 or invalid lengths.
    let unavail = x64_new_label(a);
    let blk_loop = x64_new_label(a);

    // Runtime CPUID feature gate (bit 3: SHA-NI + SSSE3)
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 8);
    x64_jcc(a, CC_E, unavail);

    x64_mov_rm(a, true, RAX, RSP, 40);
    x64_cmp_ri(a, true, RAX, 8);
    x64_jcc(a, CC_NE, unavail);
    x64_mov_rm(a, true, RAX, RSP, 8);
    x64_cmp_ri(a, true, RAX, 64);
    x64_jcc(a, CC_NE, unavail);
    x64_mov_rm(a, true, R9, RSP, 24);  // data_len
    x64_cmp_ri(a, true, R9, 64);
    x64_jcc(a, CC_L, unavail);
    x64_test_ri(a, false, R9, 63);     // must be multiple of 64
    x64_jcc(a, CC_NE, unavail);

    x64_mov_rm(a, true, RDI, RSP, 48); // h_ptr
    x64_mov_ri32(a, RCX, 32);
    host_range(a, RDI, RCX, fail);
    x64_add_rr(a, true, RDI, R12);

    x64_mov_rm(a, true, RSI, RSP, 32); // data_ptr
    host_range(a, RSI, R9, fail);
    x64_add_rr(a, true, RSI, R12);

    x64_mov_rm(a, true, R8, RSP, 16);  // k_ptr
    x64_mov_ri32(a, RCX, 256);
    host_range(a, R8, RCX, fail);
    x64_add_rr(a, true, R8, R12);

    let ro_bswap32 = x64_add_v128_rodata(a, 0x0405060700010203, 0x0c0d0e0f08090a0b);
    x64_movdqu_rip(a, 10, ro_bswap32); // xmm10 = bswap32

    // Load h[0..7] -> STATE0 (xmm1) = (F,E,B,A), STATE1 (xmm2) = (H,G,D,C)
    x64_movdqu_rm(a, 3, RDI, 0);        // [A, B, C, D]
    x64_movdqu_rm(a, 4, RDI, 16);       // [E, F, G, H]
    x64_pshufd(a, 3, 3, 0x1b);          // [D, C, B, A]
    x64_pshufd(a, 4, 4, 0x1b);          // [H, G, F, E]
    x64_sse_op(a, 0x66, 0x6f, 1, 4);
    dd_shufps(a, 1, 3, 0x44);           // xmm1 = STATE0 = [H, G, D, C]
    x64_sse_op(a, 0x66, 0x6f, 2, 4);
    dd_shufps(a, 2, 3, 0xee);           // xmm2 = STATE1 = [F, E, B, A]

    x64_bind(a, blk_loop);
    x64_sse_op(a, 0x66, 0x6f, 8, 1);    // SAVED0 = STATE0
    x64_sse_op(a, 0x66, 0x6f, 9, 2);    // SAVED1 = STATE1

    // Load 4 message vectors (xmm3..xmm6) and byte-swap each 32-bit word
    x64_movdqu_rm(a, 3, RSI, 0);  x64_sse38_op(a, 0x00, 3, 10);
    x64_movdqu_rm(a, 4, RSI, 16); x64_sse38_op(a, 0x00, 4, 10);
    x64_movdqu_rm(a, 5, RSI, 32); x64_sse38_op(a, 0x00, 5, 10);
    x64_movdqu_rm(a, 6, RSI, 48); x64_sse38_op(a, 0x00, 6, 10);

    // Emit all 16 groups of 4 rounds (64 rounds total)
    let mregs: u8[4] = [3, 4, 5, 6];
    for g in 16 {
        let m0 = mregs[g & 3];
        let m1 = mregs[(g + 1) & 3];
        let m2 = mregs[(g + 2) & 3];
        let m3 = mregs[(g + 3) & 3];
        // xmm0 = m0 + K[4*g..4*g+3]
        x64_movdqu_rm(a, 0, R8, (g as i32) * 16);
        x64_sse_op(a, 0x66, 0xfe, 0, m0); // paddd xmm0, m0
        dd_sha_op(a, 0xcb, 1, 2);         // sha256rnds2 STATE0, STATE1, xmm0
        x64_pshufd(a, 0, 0, 0x0e);        // shift upper 2 dwords to low 2
        dd_sha_op(a, 0xcb, 2, 1);         // sha256rnds2 STATE1, STATE0, xmm0
        // Update m0 for group g+4 (when g < 12)
        if g < 12 {
            dd_sha_op(a, 0xcc, m0, m1);       // sha256msg1 m0, m1
            x64_sse_op(a, 0x66, 0x6f, 7, m3);
            x64_sse3a_op_imm(a, 0x0f, 7, m2, 4); // palignr xmm7, m2, 4
            x64_sse_op(a, 0x66, 0xfe, m0, 7); // paddd m0, xmm7
            dd_sha_op(a, 0xcd, m0, m3);       // sha256msg2 m0, m3
        }
    }

    // Accumulate saved state
    x64_sse_op(a, 0x66, 0xfe, 1, 8);    // paddd STATE0, SAVED0
    x64_sse_op(a, 0x66, 0xfe, 2, 9);    // paddd STATE1, SAVED1

    x64_add_ri(a, true, RSI, 64);
    x64_sub_ri(a, true, R9, 64);
    x64_jcc(a, CC_NE, blk_loop);

    // Unpack STATE0=[H,G,D,C], STATE1=[F,E,B,A] back to [A,B,C,D] and [E,F,G,H]
    x64_sse_op(a, 0x66, 0x6f, 3, 1);
    dd_shufps(a, 3, 2, 0xee);           // [D, C, B, A]
    x64_pshufd(a, 3, 3, 0x1b);          // [A, B, C, D]
    x64_sse_op(a, 0x66, 0x6f, 4, 1);
    dd_shufps(a, 4, 2, 0x44);           // [H, G, F, E]
    x64_pshufd(a, 4, 4, 0x1b);          // [E, F, G, H]
    x64_movdqu_mr(a, RDI, 0, 3);
    x64_movdqu_mr(a, RDI, 16, 4);
    // Zeroize message/state XMM regs and volatile GPRs before returning
    for r in 11 { x64_sse_op(a, 0x66, 0xef, r as! u8, r as! u8); }
    x64_xor_rr(a, false, RCX, RCX);
    x64_xor_rr(a, false, RDX, RDX);
    x64_xor_rr(a, false, RSI, RSI);
    x64_xor_rr(a, false, RDI, RDI);
    x64_xor_rr(a, false, R8, R8);
    x64_xor_rr(a, false, R9, R9);
    x64_xor_rr(a, false, R10, R10);
    x64_xor_rr(a, false, R11, R11);

    x64_mov_ri32(a, RAX, 1);
    host_return(a, 6, true);

    x64_bind(a, unavail);
    x64_xor_rr(a, false, RAX, RAX);
    host_return(a, 6, true);
    return;
}

fn dd_fast_dd_sha512_blocks(a: X64Asm&, fail: i64) {
    // Baseline x86-64 constant-time SHA-512/384 multi-block compression.
    // All 8 state words a..h stay in GPRs (R8..R11, RBX, RBP, R13, R14) across
    // all 80 unrolled rounds with a 16-word rolling W[0..15] ring on stack.
    // Args: [RSP+48]=h_ptr, [RSP+40]=h_len (8 u64 = 64B),
    //       [RSP+32]=data_ptr, [RSP+24]=data_len (multiple of 128, >= 128),
    //       [RSP+16]=k_ptr, [RSP+8]=k_len (80 u64 = 640B)
    let bad = x64_new_label(a);
    let blk_loop = x64_new_label(a);

    x64_mov_rm(a, true, RAX, RSP, 40);
    x64_cmp_ri(a, true, RAX, 8);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 8);
    x64_cmp_ri(a, true, RAX, 80);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, R9, RSP, 24);  // data_len
    x64_cmp_ri(a, true, R9, 128);
    x64_jcc(a, CC_L, bad);
    x64_test_ri(a, false, R9, 127);    // must be multiple of 128
    x64_jcc(a, CC_NE, bad);

    x64_mov_rm(a, true, RDI, RSP, 48); // h_ptr
    x64_mov_ri32(a, RCX, 64);
    host_range(a, RDI, RCX, fail);
    x64_add_rr(a, true, RDI, R12);

    x64_mov_rm(a, true, RSI, RSP, 32); // data_ptr
    host_range(a, RSI, R9, fail);
    x64_add_rr(a, true, RSI, R12);

    x64_mov_rm(a, true, R8, RSP, 16);  // k_ptr
    x64_mov_ri32(a, RCX, 640);
    host_range(a, R8, RCX, fail);
    x64_add_rr(a, true, R8, R12);

    x64_push(a, RBX);
    x64_push(a, RBP);
    x64_push(a, R13);
    x64_push(a, R14);
    x64_sub_ri(a, true, RSP, 176);
    x64_mov_mr(a, true, RSP, 128, RDI); // h_ptr
    x64_mov_mr(a, true, RSP, 136, RSI); // data_ptr
    x64_mov_mr(a, true, RSP, 144, R9);  // bytes_left
    x64_mov_mr(a, true, RSP, 152, R8);  // k_ptr
    x64_lea_disp(a, RAX, R8, 640);
    x64_mov_mr(a, true, RSP, 160, RAX); // k_end

    // Load initial state h[0..7] into R8, R9, R10, R11, RBX, RBP, R13, R14
    x64_mov_rm(a, true, R8, RDI, 0);
    x64_mov_rm(a, true, R9, RDI, 8);
    x64_mov_rm(a, true, R10, RDI, 16);
    x64_mov_rm(a, true, R11, RDI, 24);
    x64_mov_rm(a, true, RBX, RDI, 32);
    x64_mov_rm(a, true, RBP, RDI, 40);
    x64_mov_rm(a, true, R13, RDI, 48);
    x64_mov_rm(a, true, R14, RDI, 56);

    // CPUID-gated AVX+BMI2 fast path (bits 4+5 of GL_FEATURES: AVX+SSSE3+BMI2+OSXSAVE).
    // Keeps rolling W[0..15] in XMM0..XMM7 (zero stack W traffic) and runs BMI2 rorx rounds.
    let sregs: u8[8] = [R8, R9, R10, R11, RBX, RBP, R13, R14];
    let sha512_avx_blk = x64_new_label(a);
    let sha512_avx_rloop = x64_new_label(a);
    let sha512_cleanup = x64_new_label(a);
    let ro_bswap64 = x64_add_v128_rodata(a, 0x0001020304050607, 0x08090a0b0c0d0e0f);

    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_alu_ri(a, false, 4, RAX, 48);
    x64_cmp_ri(a, false, RAX, 48);
    x64_jcc(a, CC_NE, blk_loop);

    dd_vmovdqu_rip(a, 15, ro_bswap64);
    x64_bind(a, sha512_avx_blk);
    x64_mov_rm(a, true, RSI, RSP, 136);
    x64_mov_rm(a, true, RDI, RSP, 152);
    // Load and byte-swap 16 u64 message words into XMM0..XMM7, then run rounds 0..15.
    for k in 8 {
        let xk: u8 = k as! u8;
        let off: i32 = (k as i32) * 16;
        dd_vex_rm(a, false, 1, 2, 0x6f, xk, 0, RSI, off);     // vmovdqu xk, [rsi + off]
        dd_vex_rr(a, false, 2, 1, 0x00, xk, xk, 15);          // vpshufb xk, xk, xmm15
    }
    for k in 8 {
        let xk: u8 = k as! u8;
        let off: i32 = (k as i32) * 16;
        dd_vex_rm(a, false, 1, 1, 0xd4, 12, xk, RDI, off);    // vpaddq xmm12, xk, [rdi + off]
        let r0 = k * 2;
        let rot0 = (8 - (r0 & 7)) & 7;
        dd_vmovq_r64_xmm(a, RAX, 12);
        dd_emit_sha512_round_bmi2(a, sregs[rot0], sregs[(rot0 + 1) & 7], sregs[(rot0 + 2) & 7],
                                  sregs[(rot0 + 3) & 7], sregs[(rot0 + 4) & 7], sregs[(rot0 + 5) & 7],
                                  sregs[(rot0 + 6) & 7], sregs[(rot0 + 7) & 7]);
        let r1 = r0 + 1;
        let rot1 = (8 - (r1 & 7)) & 7;
        dd_vpextrq_r64_xmm(a, RAX, 12, 1);
        dd_emit_sha512_round_bmi2(a, sregs[rot1], sregs[(rot1 + 1) & 7], sregs[(rot1 + 2) & 7],
                                  sregs[(rot1 + 3) & 7], sregs[(rot1 + 4) & 7], sregs[(rot1 + 5) & 7],
                                  sregs[(rot1 + 6) & 7], sregs[(rot1 + 7) & 7]);
    }
    x64_add_ri(a, true, RDI, 128);
    x64_bind(a, sha512_avx_rloop);
    for k in 8 {
        dd_emit_sha512_sched_pair_avx(a, k);
        let xk: u8 = k as! u8;
        let off: i32 = (k as i32) * 16;
        dd_vex_rm(a, false, 1, 1, 0xd4, 12, xk, RDI, off);    // vpaddq xmm12, xk, [rdi + off]
        let r0 = k * 2;
        let rot0 = (8 - (r0 & 7)) & 7;
        dd_vmovq_r64_xmm(a, RAX, 12);
        dd_emit_sha512_round_bmi2(a, sregs[rot0], sregs[(rot0 + 1) & 7], sregs[(rot0 + 2) & 7],
                                  sregs[(rot0 + 3) & 7], sregs[(rot0 + 4) & 7], sregs[(rot0 + 5) & 7],
                                  sregs[(rot0 + 6) & 7], sregs[(rot0 + 7) & 7]);
        let r1 = r0 + 1;
        let rot1 = (8 - (r1 & 7)) & 7;
        dd_vpextrq_r64_xmm(a, RAX, 12, 1);
        dd_emit_sha512_round_bmi2(a, sregs[rot1], sregs[(rot1 + 1) & 7], sregs[(rot1 + 2) & 7],
                                  sregs[(rot1 + 3) & 7], sregs[(rot1 + 4) & 7], sregs[(rot1 + 5) & 7],
                                  sregs[(rot1 + 6) & 7], sregs[(rot1 + 7) & 7]);
    }
    x64_add_ri(a, true, RDI, 128);
    x64_alu_rm(a, true, 0x3b, RDI, RSP, 160);
    x64_jcc(a, CC_B, sha512_avx_rloop);

    // Accumulate into [h_ptr + 0..56] and keep in R8..R14 for next block.
    x64_mov_rm(a, true, RDI, RSP, 128);
    x64_alu_rm(a, true, 0x03, R8, RDI, 0);   x64_mov_mr(a, true, RDI, 0, R8);
    x64_alu_rm(a, true, 0x03, R9, RDI, 8);   x64_mov_mr(a, true, RDI, 8, R9);
    x64_alu_rm(a, true, 0x03, R10, RDI, 16); x64_mov_mr(a, true, RDI, 16, R10);
    x64_alu_rm(a, true, 0x03, R11, RDI, 24); x64_mov_mr(a, true, RDI, 24, R11);
    x64_alu_rm(a, true, 0x03, RBX, RDI, 32); x64_mov_mr(a, true, RDI, 32, RBX);
    x64_alu_rm(a, true, 0x03, RBP, RDI, 40); x64_mov_mr(a, true, RDI, 40, RBP);
    x64_alu_rm(a, true, 0x03, R13, RDI, 48); x64_mov_mr(a, true, RDI, 48, R13);
    x64_alu_rm(a, true, 0x03, R14, RDI, 56); x64_mov_mr(a, true, RDI, 56, R14);

    x64_mov_rm(a, true, RAX, RSP, 136);
    x64_add_ri(a, true, RAX, 128);
    x64_mov_mr(a, true, RSP, 136, RAX);
    x64_mov_rm(a, true, RAX, RSP, 144);
    x64_sub_ri(a, true, RAX, 128);
    x64_mov_mr(a, true, RSP, 144, RAX);
    x64_jcc(a, CC_NE, sha512_avx_blk);

    // Zeroize all 16 XMM registers (W schedule + scratch + mask) and vzeroupper.
    for xr in 16 {
        let r: u8 = xr as! u8;
        dd_vex_rr(a, false, 1, 1, 0xef, r, r, r);
    }
    a.code.append([0xc5, 0xf8, 0x77]); // vzeroupper
    x64_jmp(a, sha512_cleanup);

    x64_bind(a, blk_loop);
    // Load & byte-swap 16 64-bit message words into W[0..15] at [RSP+0..128]
    x64_mov_rm(a, true, RSI, RSP, 136);
    for i in 16 {
        let off: i32 = (i as i32) * 8;
        x64_mov_rm(a, true, RAX, RSI, off);
        dd_bswap64(a, RAX);
        x64_mov_mr(a, true, RSP, off, RAX);
    }

    // Keep RDI = &K[r] live across all 80 rounds: 16 rounds (0..15) + 4x16 rolled loop (16..79).
    x64_mov_rm(a, true, RDI, RSP, 152);
    for r in 16 {
        let rot = (8 - (r & 7)) & 7;
        let ra = sregs[rot];
        let rb = sregs[(rot + 1) & 7];
        let rc = sregs[(rot + 2) & 7];
        let rd = sregs[(rot + 3) & 7];
        let re = sregs[(rot + 4) & 7];
        let rf = sregs[(rot + 5) & 7];
        let rg = sregs[(rot + 6) & 7];
        let rh = sregs[(rot + 7) & 7];
        x64_mov_rm(a, true, RAX, RSP, (r as i32) * 8);
        x64_alu_rm(a, true, 0x03, RAX, RDI, (r as i32) * 8);
        x64_add_rr(a, true, RAX, rh);
        x64_mov_rr(a, true, RCX, re);
        x64_mov_rr(a, true, RDX, re);
        x64_mov_rr(a, true, RSI, re);
        x64_shift_imm(a, true, 1, RCX, 14);
        x64_shift_imm(a, true, 1, RDX, 18);
        x64_shift_imm(a, true, 1, RSI, 41);
        x64_xor_rr(a, true, RCX, RDX);
        x64_xor_rr(a, true, RCX, RSI);
        x64_add_rr(a, true, RAX, RCX);
        x64_mov_rr(a, true, RCX, rf);
        x64_xor_rr(a, true, RCX, rg);
        x64_alu_rr(a, true, 0x21, RCX, re);
        x64_xor_rr(a, true, RCX, rg);
        x64_add_rr(a, true, RAX, RCX);
        x64_add_rr(a, true, rd, RAX);
        x64_mov_rr(a, true, RCX, ra);
        x64_mov_rr(a, true, RDX, ra);
        x64_mov_rr(a, true, RSI, ra);
        x64_shift_imm(a, true, 1, RCX, 28);
        x64_shift_imm(a, true, 1, RDX, 34);
        x64_shift_imm(a, true, 1, RSI, 39);
        x64_xor_rr(a, true, RCX, RDX);
        x64_xor_rr(a, true, RCX, RSI);
        x64_mov_rr(a, true, RDX, ra);
        x64_or_rr(a, true, RDX, rb);
        x64_alu_rr(a, true, 0x21, RDX, rc);
        x64_mov_rr(a, true, RSI, ra);
        x64_alu_rr(a, true, 0x21, RSI, rb);
        x64_or_rr(a, true, RDX, RSI);
        x64_add_rr(a, true, RAX, RCX);
        x64_add_rr(a, true, RAX, RDX);
        x64_mov_rr(a, true, rh, RAX);
    }
    x64_add_ri(a, true, RDI, 128);
    let sha512_rloop = x64_new_label(a);
    x64_bind(a, sha512_rloop);
    for r in 16 {
        let rot = (8 - (r & 7)) & 7;
        let ra = sregs[rot];
        let rb = sregs[(rot + 1) & 7];
        let rc = sregs[(rot + 2) & 7];
        let rd = sregs[(rot + 3) & 7];
        let re = sregs[(rot + 4) & 7];
        let rf = sregs[(rot + 5) & 7];
        let rg = sregs[(rot + 6) & 7];
        let rh = sregs[(rot + 7) & 7];
        let w1_off: i32 = (((r + 1) & 15) as i32) * 8;
        let w9_off: i32 = (((r + 9) & 15) as i32) * 8;
        let w14_off: i32 = (((r + 14) & 15) as i32) * 8;
        let wi_off: i32 = (r as i32) * 8;
        // s0 = ror(W[(r+1)&15], 1) ^ ror(.., 8) ^ shr(.., 7)
        x64_mov_rm(a, true, RAX, RSP, w1_off);
        x64_mov_rr(a, true, RCX, RAX);
        x64_mov_rr(a, true, RDX, RAX);
        x64_shift_imm(a, true, 1, RAX, 1);
        x64_shift_imm(a, true, 1, RCX, 8);
        x64_shift_imm(a, true, 5, RDX, 7);
        x64_xor_rr(a, true, RAX, RCX);
        x64_xor_rr(a, true, RAX, RDX);
        // s1 = ror(W[(r+14)&15], 19) ^ ror(.., 61) ^ shr(.., 6) using RSI (preserves RDI=k_ptr!)
        x64_mov_rm(a, true, RSI, RSP, w14_off);
        x64_mov_rr(a, true, RCX, RSI);
        x64_mov_rr(a, true, RDX, RSI);
        x64_shift_imm(a, true, 1, RSI, 19);
        x64_shift_imm(a, true, 1, RCX, 61);
        x64_shift_imm(a, true, 5, RDX, 6);
        x64_xor_rr(a, true, RSI, RCX);
        x64_xor_rr(a, true, RSI, RDX);
        x64_add_rr(a, true, RAX, RSI);
        x64_alu_rm(a, true, 0x03, RAX, RSP, wi_off);
        x64_alu_rm(a, true, 0x03, RAX, RSP, w9_off);
        x64_mov_mr(a, true, RSP, wi_off, RAX);
        // RAX = W[r] + K[r] + h
        x64_alu_rm(a, true, 0x03, RAX, RDI, wi_off);
        x64_add_rr(a, true, RAX, rh);
        x64_mov_rr(a, true, RCX, re);
        x64_mov_rr(a, true, RDX, re);
        x64_mov_rr(a, true, RSI, re);
        x64_shift_imm(a, true, 1, RCX, 14);
        x64_shift_imm(a, true, 1, RDX, 18);
        x64_shift_imm(a, true, 1, RSI, 41);
        x64_xor_rr(a, true, RCX, RDX);
        x64_xor_rr(a, true, RCX, RSI);
        x64_add_rr(a, true, RAX, RCX);
        x64_mov_rr(a, true, RCX, rf);
        x64_xor_rr(a, true, RCX, rg);
        x64_alu_rr(a, true, 0x21, RCX, re);
        x64_xor_rr(a, true, RCX, rg);
        x64_add_rr(a, true, RAX, RCX);
        x64_add_rr(a, true, rd, RAX);
        x64_mov_rr(a, true, RCX, ra);
        x64_mov_rr(a, true, RDX, ra);
        x64_mov_rr(a, true, RSI, ra);
        x64_shift_imm(a, true, 1, RCX, 28);
        x64_shift_imm(a, true, 1, RDX, 34);
        x64_shift_imm(a, true, 1, RSI, 39);
        x64_xor_rr(a, true, RCX, RDX);
        x64_xor_rr(a, true, RCX, RSI);
        x64_mov_rr(a, true, RDX, ra);
        x64_or_rr(a, true, RDX, rb);
        x64_alu_rr(a, true, 0x21, RDX, rc);
        x64_mov_rr(a, true, RSI, ra);
        x64_alu_rr(a, true, 0x21, RSI, rb);
        x64_or_rr(a, true, RDX, RSI);
        x64_add_rr(a, true, RAX, RCX);
        x64_add_rr(a, true, RAX, RDX);
        x64_mov_rr(a, true, rh, RAX);
    }
    x64_add_ri(a, true, RDI, 128);
    x64_alu_rm(a, true, 0x3b, RDI, RSP, 160); // cmp rdi, k_end
    x64_jcc(a, CC_B, sha512_rloop);

    // Accumulate into [h_ptr + 0..56] and keep in R8..R14 for next block
    x64_mov_rm(a, true, RDI, RSP, 128);
    x64_alu_rm(a, true, 0x03, R8, RDI, 0);   x64_mov_mr(a, true, RDI, 0, R8);
    x64_alu_rm(a, true, 0x03, R9, RDI, 8);   x64_mov_mr(a, true, RDI, 8, R9);
    x64_alu_rm(a, true, 0x03, R10, RDI, 16); x64_mov_mr(a, true, RDI, 16, R10);
    x64_alu_rm(a, true, 0x03, R11, RDI, 24); x64_mov_mr(a, true, RDI, 24, R11);
    x64_alu_rm(a, true, 0x03, RBX, RDI, 32); x64_mov_mr(a, true, RDI, 32, RBX);
    x64_alu_rm(a, true, 0x03, RBP, RDI, 40); x64_mov_mr(a, true, RDI, 40, RBP);
    x64_alu_rm(a, true, 0x03, R13, RDI, 48); x64_mov_mr(a, true, RDI, 48, R13);
    x64_alu_rm(a, true, 0x03, R14, RDI, 56); x64_mov_mr(a, true, RDI, 56, R14);

    x64_mov_rm(a, true, RAX, RSP, 136);
    x64_add_ri(a, true, RAX, 128);
    x64_mov_mr(a, true, RSP, 136, RAX);
    x64_mov_rm(a, true, RAX, RSP, 144);
    x64_sub_ri(a, true, RAX, 128);
    x64_mov_mr(a, true, RSP, 144, RAX);
    x64_jcc(a, CC_NE, blk_loop);

    // Zeroize complete 176-byte stack frame (W[0..15] and spill slots) and volatile GPRs before returning
    x64_bind(a, sha512_cleanup);
    x64_sse_op(a, 0x66, 0xef, 0, 0);
    for off in 11 { x64_movdqu_mr(a, RSP, (off as i32) * 16, 0); }
    x64_xor_rr(a, false, RCX, RCX);
    x64_xor_rr(a, false, RDX, RDX);
    x64_xor_rr(a, false, RSI, RSI);
    x64_xor_rr(a, false, RDI, RDI);
    x64_xor_rr(a, false, R8, R8);
    x64_xor_rr(a, false, R9, R9);
    x64_xor_rr(a, false, R10, R10);
    x64_xor_rr(a, false, R11, R11);
    x64_add_ri(a, true, RSP, 176);
    x64_pop(a, R14);
    x64_pop(a, R13);
    x64_pop(a, RBP);
    x64_pop(a, RBX);
    x64_mov_ri32(a, RAX, 1);
    host_return(a, 6, true);

    x64_bind(a, bad);
    x64_xor_rr(a, false, RAX, RAX);
    host_return(a, 6, true);
    return;
}

fn dd_fast_dd_x25519(a: X64Asm&, fail: i64) {
    // Constant-time baseline x86-64 RFC 7748 X25519 scalar multiplication.
    // Strictly branchless cmov/SSE2 cswap, zero secret branches or secret-dependent
    // memory accesses, 4x64-bit arithmetic mod 2^255 - 19, full stack zeroization.
    // Args: [RSP+48]=scalar_ptr, [RSP+40]=scalar_len (32),
    //       [RSP+32]=point_ptr,  [RSP+24]=point_len  (32),
    //       [RSP+16]=out_ptr,    [RSP+8]=out_len     (32)
    let bad = x64_new_label(a);
    let ladder_loop = x64_new_label(a);
    let sub_mul = x64_new_label(a);
    let sub_sqr = x64_new_label(a);
    let sub_sqn = x64_new_label(a);
    let sub_add = x64_new_label(a);
    let sub_sub = x64_new_label(a);
    let sub_a24 = x64_new_label(a);
    let sub_cswap = x64_new_label(a);

    x64_mov_rm(a, true, RAX, RSP, 40);
    x64_cmp_ri(a, true, RAX, 32);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 24);
    x64_cmp_ri(a, true, RAX, 32);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 8);
    x64_cmp_ri(a, true, RAX, 32);
    x64_jcc(a, CC_NE, bad);

    x64_mov_ri32(a, RCX, 32);
    x64_mov_rm(a, true, RDI, RSP, 48); // scalar_ptr
    host_range(a, RDI, RCX, fail);
    x64_add_rr(a, true, RDI, R12);
    x64_mov_rm(a, true, RSI, RSP, 32); // point_ptr
    host_range(a, RSI, RCX, fail);
    x64_add_rr(a, true, RSI, R12);
    x64_mov_rm(a, true, R8, RSP, 16);  // out_ptr
    host_range(a, R8, RCX, fail);
    x64_add_rr(a, true, R8, R12);

    x64_push(a, RBX);
    x64_push(a, RBP);
    x64_push(a, R13);
    x64_push(a, R14);
    x64_sub_ri(a, true, RSP, 640);
    x64_mov_rr(a, true, RBP, RSP);

    x64_mov_mr(a, true, RBP, 608, R8); // out_ptr

    // Copy & clamp scalar k -> [RBP+0..31]
    dd_copy32(a, RBP, 0, RDI, 0);
    x64_load_disp8_zx(a, RAX, RBP, 0);
    x64_alu_ri(a, false, 4, RAX, 248);  // k[0] &= 248
    x64_store_disp8(a, RBP, 0, RAX);
    x64_load_disp8_zx(a, RAX, RBP, 31);
    x64_alu_ri(a, false, 4, RAX, 127);  // k[31] &= 127
    x64_alu_ri(a, false, 1, RAX, 64);   // k[31] |= 64
    x64_store_disp8(a, RBP, 31, RAX);

    // Copy & mask top bit of u-coordinate -> x1 ([RBP+32..63]) and x3 ([RBP+128..159])
    dd_copy32(a, RBP, 32, RSI, 0);
    x64_load_disp8_zx(a, RAX, RBP, 63);
    x64_alu_ri(a, false, 4, RAX, 127);  // u[31] &= 127 (RFC 7748 §5)
    x64_store_disp8(a, RBP, 63, RAX);
    dd_copy32(a, RBP, 128, RBP, 32);    // x3 = x1

    // x2 = 1 ([RBP+64]), z2 = 0 ([RBP+96]), z3 = 1 ([RBP+160]), swap = 0 ([RBP+624])
    dd_zero32(a, RBP, 64);
    dd_zero32(a, RBP, 96);
    dd_zero32(a, RBP, 160);
    x64_mov_ri32(a, RAX, 1);
    x64_mov_mr(a, true, RBP, 64, RAX);  // x2 = 1
    x64_mov_mr(a, true, RBP, 160, RAX); // z3 = 1
    x64_xor_rr(a, false, RAX, RAX);
    x64_mov_mr(a, true, RBP, 624, RAX); // swap = 0

    // Montgomery ladder: t = 254 down to 0
    x64_mov_ri32(a, RAX, 254);
    x64_mov_mr(a, true, RBP, 616, RAX);

    x64_bind(a, ladder_loop);
    // bit = (k[t >> 3] >> (t & 7)) & 1
    x64_mov_rm(a, true, RAX, RBP, 616);
    x64_mov_rr(a, true, RCX, RAX);
    x64_shift_imm(a, true, 5, RAX, 3);
    x64_lea_disp(a, RSI, RBP, 0);
    x64_add_rr(a, true, RSI, RAX);
    x64_load_disp8_zx(a, RAX, RSI, 0);
    x64_alu_ri(a, false, 4, RCX, 7);
    x64_shift_cl(a, true, 5, RAX);
    x64_alu_ri(a, false, 4, RAX, 1);
    x64_call(a, sub_cswap);

    // A=x2+z2 (192), AA=A^2 (224), B=x2-z2 (256), BB=B^2 (288), E=AA-BB (320)
    dd_call_bin(a, sub_add, RBP, 64, RBP, 96, RBP, 192);
    dd_call_un(a, sub_sqr, RBP, 192, RBP, 224);
    dd_call_bin(a, sub_sub, RBP, 64, RBP, 96, RBP, 256);
    dd_call_un(a, sub_sqr, RBP, 256, RBP, 288);
    dd_call_bin(a, sub_sub, RBP, 224, RBP, 288, RBP, 320);
    // C=x3+z3 (352), D=x3-z3 (384), DA=D*A (416), CB=C*B (448)
    dd_call_bin(a, sub_add, RBP, 128, RBP, 160, RBP, 352);
    dd_call_bin(a, sub_sub, RBP, 128, RBP, 160, RBP, 384);
    dd_call_bin(a, sub_mul, RBP, 384, RBP, 192, RBP, 416);
    dd_call_bin(a, sub_mul, RBP, 352, RBP, 256, RBP, 448);
    // t1=DA+CB (480), x3=t1^2 (128), t1=DA-CB (480), t2=t1^2 (512), z3=x1*t2 (160)
    dd_call_bin(a, sub_add, RBP, 416, RBP, 448, RBP, 480);
    dd_call_un(a, sub_sqr, RBP, 480, RBP, 128);
    dd_call_bin(a, sub_sub, RBP, 416, RBP, 448, RBP, 480);
    dd_call_un(a, sub_sqr, RBP, 480, RBP, 512);
    dd_call_bin(a, sub_mul, RBP, 32, RBP, 512, RBP, 160);
    // x2=AA*BB (64), t1=121665*E (480), t2=AA+t1 (512), z2=E*t2 (96)
    dd_call_bin(a, sub_mul, RBP, 224, RBP, 288, RBP, 64);
    dd_call_un(a, sub_a24, RBP, 320, RBP, 480);
    dd_call_bin(a, sub_add, RBP, 224, RBP, 480, RBP, 512);
    dd_call_bin(a, sub_mul, RBP, 320, RBP, 512, RBP, 96);

    x64_mov_rm(a, true, RAX, RBP, 616);
    x64_sub_ri(a, true, RAX, 1);
    x64_mov_mr(a, true, RBP, 616, RAX);
    x64_jcc(a, CC_GE, ladder_loop);

    // Final conditional swap (bit = 0 -> swap iff saved swap == 1)
    x64_xor_rr(a, false, RAX, RAX);
    x64_call(a, sub_cswap);

    // Invert z2 ([RBP+96]) via ref10 chain -> [RBP+192]
    dd_call_un(a, sub_sqr, RBP, 96, RBP, 192);                                // z2 = z^2
    dd_call_sqn(a, sub_sqn, RBP, 192, RBP, 544, 2);
    dd_call_bin(a, sub_mul, RBP, 96, RBP, 544, RBP, 224);                     // z9
    dd_call_bin(a, sub_mul, RBP, 192, RBP, 224, RBP, 256);                    // z11
    dd_call_un(a, sub_sqr, RBP, 256, RBP, 544);
    dd_call_bin(a, sub_mul, RBP, 224, RBP, 544, RBP, 288);                    // z_5
    dd_call_sqn(a, sub_sqn, RBP, 288, RBP, 544, 5);
    dd_call_bin(a, sub_mul, RBP, 544, RBP, 288, RBP, 320);                    // z_10
    dd_call_sqn(a, sub_sqn, RBP, 320, RBP, 544, 10);
    dd_call_bin(a, sub_mul, RBP, 544, RBP, 320, RBP, 352);                    // z_20
    dd_call_sqn(a, sub_sqn, RBP, 352, RBP, 544, 20);
    dd_call_bin(a, sub_mul, RBP, 544, RBP, 352, RBP, 384);                    // z_40
    dd_call_sqn(a, sub_sqn, RBP, 384, RBP, 544, 10);
    dd_call_bin(a, sub_mul, RBP, 544, RBP, 320, RBP, 416);                    // z_50
    dd_call_sqn(a, sub_sqn, RBP, 416, RBP, 544, 50);
    dd_call_bin(a, sub_mul, RBP, 544, RBP, 416, RBP, 448);                    // z_100
    dd_call_sqn(a, sub_sqn, RBP, 448, RBP, 544, 100);
    dd_call_bin(a, sub_mul, RBP, 544, RBP, 448, RBP, 480);                    // z_200
    dd_call_sqn(a, sub_sqn, RBP, 480, RBP, 544, 50);
    dd_call_bin(a, sub_mul, RBP, 544, RBP, 416, RBP, 512);                    // z_250
    dd_call_sqn(a, sub_sqn, RBP, 512, RBP, 544, 5);
    dd_call_bin(a, sub_mul, RBP, 544, RBP, 256, RBP, 192);                    // z_inv
    dd_call_bin(a, sub_mul, RBP, 64, RBP, 192, RBP, 224);                     // out = x2 * z_inv

    // Constant-time canonical reduction of [RBP+224] into [0, 2^255 - 20]
    x64_mov_rm(a, true, R8, RBP, 224);
    x64_mov_rm(a, true, R9, RBP, 232);
    x64_mov_rm(a, true, R10, RBP, 240);
    x64_mov_rm(a, true, R11, RBP, 248);
    // Step 1: fold bit 255 (r3 >> 63) as +19 so r in [0, 2^255 + 18] < 2p
    x64_mov_rr(a, true, RAX, R11);
    x64_shift_imm(a, true, 5, RAX, 63);   // b255 in {0, 1}
    x64_mov_ri32(a, RDX, 19);
    dd_mul_rr(a, RDX);                    // rax = 19 * b255
    x64_shift_imm(a, true, 4, R11, 1);
    x64_shift_imm(a, true, 5, R11, 1);    // clear bit 63 of r3
    x64_add_rr(a, true, R8, RAX);
    x64_alu_ri(a, true, 2, R9, 0);
    x64_alu_ri(a, true, 2, R10, 0);
    x64_alu_ri(a, true, 2, R11, 0);
    // Step 2: t = r + 19; bit 63 of t3 == 1 iff r >= p
    x64_mov_rr(a, true, RDI, R8);
    x64_mov_rr(a, true, RSI, R9);
    x64_mov_rr(a, true, RCX, R10);
    x64_mov_rr(a, true, RDX, R11);
    x64_add_ri(a, true, RDI, 19);
    x64_alu_ri(a, true, 2, RSI, 0);
    x64_alu_ri(a, true, 2, RCX, 0);
    x64_alu_ri(a, true, 2, RDX, 0);
    // mask = -1 if t3 bit 63 is set, else 0; clear bit 63 of t3
    x64_mov_rr(a, true, RAX, RDX);
    x64_shift_imm(a, true, 7, RAX, 63);   // sar rax, 63
    x64_shift_imm(a, true, 4, RDX, 1);
    x64_shift_imm(a, true, 5, RDX, 1);
    // Constant-time blend: r_i ^= mask & (r_i ^ t_i)
    x64_xor_rr(a, true, RDI, R8);  x64_and_rr(a, true, RDI, RAX); x64_xor_rr(a, true, R8, RDI);
    x64_xor_rr(a, true, RSI, R9);  x64_and_rr(a, true, RSI, RAX); x64_xor_rr(a, true, R9, RSI);
    x64_xor_rr(a, true, RCX, R10); x64_and_rr(a, true, RCX, RAX); x64_xor_rr(a, true, R10, RCX);
    x64_xor_rr(a, true, RDX, R11); x64_and_rr(a, true, RDX, RAX); x64_xor_rr(a, true, R11, RDX);

    x64_mov_rm(a, true, RDI, RBP, 608);   // out_ptr
    x64_mov_mr(a, true, RDI, 0, R8);
    x64_mov_mr(a, true, RDI, 8, R9);
    x64_mov_mr(a, true, RDI, 16, R10);
    x64_mov_mr(a, true, RDI, 24, R11);

    // Zeroize entire stack frame (scalar k and all ladder intermediates), XMM regs, and volatile GPRs
    for r in 5 { x64_sse_op(a, 0x66, 0xef, r as! u8, r as! u8); }
    for off in 40 { x64_movdqu_mr(a, RBP, (off as i32) * 16, 0); }
    x64_xor_rr(a, false, RCX, RCX);
    x64_xor_rr(a, false, RDX, RDX);
    x64_xor_rr(a, false, RSI, RSI);
    x64_xor_rr(a, false, RDI, RDI);
    x64_xor_rr(a, false, R8, R8);
    x64_xor_rr(a, false, R9, R9);
    x64_xor_rr(a, false, R10, R10);
    x64_xor_rr(a, false, R11, R11);

    x64_add_ri(a, true, RSP, 640);
    x64_pop(a, R14);
    x64_pop(a, R13);
    x64_pop(a, RBP);
    x64_pop(a, RBX);
    x64_mov_ri32(a, RAX, 1);
    host_return(a, 6, true);

    x64_bind(a, bad);
    x64_xor_rr(a, false, RAX, RAX);
    host_return(a, 6, true);

    // --- Subroutines for dd_x25519 (all strictly constant-time) ---
    x64_bind(a, sub_cswap);
    x64_mov_rm(a, true, RDX, RBP, 624);
    x64_xor_rr(a, true, RDX, RAX);
    x64_mov_mr(a, true, RBP, 624, RAX);
    x64_xor_rr(a, false, RAX, RAX);
    x64_sub_rr(a, true, RAX, RDX);       // mask = 0 or -1
    x64_movq_xmm_gpr(a, 4, RAX);
    x64_pshufd(a, 4, 4, 0x44);           // broadcast 64-bit mask to 128 bits
    for off in [0, 16, 32, 48] {
        x64_movdqu_rm(a, 0, RBP, 64 + (off as i32));
        x64_movdqu_rm(a, 1, RBP, 128 + (off as i32));
        x64_sse_op(a, 0x66, 0x6f, 2, 0);
        x64_sse_op(a, 0x66, 0xef, 2, 1);
        x64_sse_op(a, 0x66, 0xdb, 2, 4);
        x64_sse_op(a, 0x66, 0xef, 0, 2);
        x64_sse_op(a, 0x66, 0xef, 1, 2);
        x64_movdqu_mr(a, RBP, 64 + (off as i32), 0);
        x64_movdqu_mr(a, RBP, 128 + (off as i32), 1);
    }
    x64_ret(a);

    x64_bind(a, sub_add);
    dd_emit_fe25519_add_body(a, R13);
    x64_ret(a);

    x64_bind(a, sub_sub);
    dd_emit_fe25519_sub_body(a, R13);
    x64_ret(a);

    let sub_mul_base = x64_new_label(a);
    let sub_sqr_base = x64_new_label(a);
    x64_bind(a, sub_mul);
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 16);
    x64_jcc(a, CC_E, sub_mul_base);
    dd_emit_fe25519_mul_adx_body(a, R13);
    x64_ret(a);
    x64_bind(a, sub_mul_base);
    dd_emit_fe25519_mul_body(a, R13);
    x64_ret(a);

    x64_bind(a, sub_sqr);
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 16);
    x64_jcc(a, CC_E, sub_sqr_base);
    dd_emit_fe25519_sqr_adx_body(a, R13);
    x64_ret(a);
    x64_bind(a, sub_sqr_base);
    dd_emit_fe25519_sqr_body(a, R13);
    x64_ret(a);

    x64_bind(a, sub_sqn);
    let sqn_loop = x64_new_label(a);
    let sqn_done = x64_new_label(a);
    x64_call(a, sub_sqr);
    x64_sub_ri(a, true, R14, 1);
    x64_jcc(a, CC_E, sqn_done);
    x64_bind(a, sqn_loop);
    x64_mov_rr(a, true, RDI, R13);
    x64_call(a, sub_sqr);
    x64_sub_ri(a, true, R14, 1);
    x64_jcc(a, CC_NE, sqn_loop);
    x64_bind(a, sqn_done);
    x64_ret(a);

    x64_bind(a, sub_a24);
    dd_emit_fe25519_a24_body(a, R13);
    x64_ret(a);
    return;
}

fn dd_fast_dd_keccak_f1600(a: X64Asm&, fail: i64) {
    // Constant-time baseline x86-64 Keccak-f[1600] (FIPS 202).
    // Zero secret-dependent branches or memory accesses; full stack zeroization.
    // Args: [RSP+32]=a_ptr, [RSP+24]=a_len (25 u64 = 200B),
    //       [RSP+16]=rc_ptr, [RSP+8]=rc_len (24 u64 = 192B)
    let bad = x64_new_label(a);
    let round_loop = x64_new_label(a);

    x64_mov_rm(a, true, RAX, RSP, 24);
    x64_cmp_ri(a, true, RAX, 25);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 8);
    x64_cmp_ri(a, true, RAX, 24);
    x64_jcc(a, CC_NE, bad);

    x64_mov_rm(a, true, RDI, RSP, 32); // a_ptr
    x64_mov_ri32(a, RCX, 200);
    host_range(a, RDI, RCX, fail);
    x64_add_rr(a, true, RDI, R12);

    x64_mov_rm(a, true, RSI, RSP, 16); // rc_ptr
    x64_mov_ri32(a, RCX, 192);
    host_range(a, RSI, RCX, fail);
    x64_add_rr(a, true, RSI, R12);

    x64_push(a, RBX);
    x64_push(a, RBP);
    x64_push(a, R13);
    x64_push(a, R14);
    // Stack: [RSP+0..199]=B[0..24], [RSP+200]=rc_end; RSI stays live as rc_ptr across all 24 rounds.
    x64_sub_ri(a, true, RSP, 224);
    x64_lea_disp(a, RAX, RSI, 192);
    x64_mov_mr(a, true, RSP, 200, RAX);

    let rhos: u8[25] = [
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14,
    ];
    let cregs: u8[5] = [R8, R9, R10, R11, RBX];
    let dregs: u8[5] = [R13, R14, RBP, RDX, RCX];

    x64_bind(a, round_loop);
    // Theta: C[x] = A[x] ^ A[x+5] ^ A[x+10] ^ A[x+15] ^ A[x+20]
    for x in 5 {
        let cr = cregs[x];
        let base_off: i32 = (x as i32) * 8;
        x64_mov_rm(a, true, cr, RDI, base_off);
        x64_alu_rm(a, true, 0x33, cr, RDI, base_off + 40);
        x64_alu_rm(a, true, 0x33, cr, RDI, base_off + 80);
        x64_alu_rm(a, true, 0x33, cr, RDI, base_off + 120);
        x64_alu_rm(a, true, 0x33, cr, RDI, base_off + 160);
    }
    // D[x] = C[(x+4)%5] ^ rol64(C[(x+1)%5], 1)
    for x in 5 {
        let dr = dregs[x];
        let c_next = cregs[(x + 1) % 5];
        let c_prev = cregs[(x + 4) % 5];
        x64_mov_rr(a, true, dr, c_next);
        x64_shift_imm(a, true, 0, dr, 1); // rol 1
        x64_xor_rr(a, true, dr, c_prev);
    }
    // Rho + Pi: B[y + 5*((2x+3y)%5)] = rol64(A[x+5y] ^ D[x], RHO[x+5y])
    for y in 5 {
        for x in 5 {
            let src = x + 5 * y;
            let dst = y + 5 * ((2 * x + 3 * y) % 5);
            let rho = rhos[src];
            x64_mov_rm(a, true, RAX, RDI, (src as i32) * 8);
            x64_xor_rr(a, true, RAX, dregs[x]);
            if rho != 0 { x64_shift_imm(a, true, 0, RAX, rho); }
            x64_mov_mr(a, true, RSP, (dst as i32) * 8, RAX);
        }
    }
    // Chi + Iota (RSI already holds live rc_ptr)
    for y in 5 {
        let row_off: i32 = (y as i32) * 40;
        for x in 5 {
            x64_mov_rm(a, true, cregs[x], RSP, row_off + (x as i32) * 8);
        }
        for x in 5 {
            x64_mov_rr(a, true, RAX, cregs[(x + 1) % 5]);
            dd_not64(a, RAX);
            x64_and_rr(a, true, RAX, cregs[(x + 2) % 5]);
            x64_xor_rr(a, true, RAX, cregs[x]);
            if y == 0 && x == 0 {
                x64_alu_rm(a, true, 0x33, RAX, RSI, 0); // xor rax, [rc_ptr]
            }
            x64_mov_mr(a, true, RDI, row_off + (x as i32) * 8, RAX);
        }
    }
    x64_add_ri(a, true, RSI, 8);
    x64_alu_rm(a, true, 0x3b, RSI, RSP, 200); // cmp rsi, rc_end
    x64_jcc(a, CC_B, round_loop);

    // Zeroize stack scratch B[0..24], spill slots, and volatile working GPRs before returning
    x64_sse_op(a, 0x66, 0xef, 0, 0);
    for off in 14 { x64_movdqu_mr(a, RSP, (off as i32) * 16, 0); }
    x64_add_ri(a, true, RSP, 224);
    x64_xor_rr(a, false, RCX, RCX);
    x64_xor_rr(a, false, RDX, RDX);
    x64_xor_rr(a, false, RSI, RSI);
    x64_xor_rr(a, false, RDI, RDI);
    x64_xor_rr(a, false, R8, R8);
    x64_xor_rr(a, false, R9, R9);
    x64_xor_rr(a, false, R10, R10);
    x64_xor_rr(a, false, R11, R11);
    x64_pop(a, R14);
    x64_pop(a, R13);
    x64_pop(a, RBP);
    x64_pop(a, RBX);
    x64_mov_ri32(a, RAX, 1);
    host_return(a, 4, true);

    x64_bind(a, bad);
    x64_xor_rr(a, false, RAX, RAX);
    host_return(a, 4, true);
    return;
}

fn dd_fast_dd_mlkem_op(a: X64Asm&, fail: i64) {
    // Constant-time baseline x86-64 ML-KEM NTT (op=0), InvNTT (op=1), MulAcc (op=2).
    // Zero secret-dependent branches or memory accesses; Barrett reduction + masked csub.
    // Args: [RSP+72]=op, [RSP+64]=dst_ptr, [RSP+56]=dst_len (256),
    //       [RSP+48]=a_ptr, [RSP+40]=a_len, [RSP+32]=b_ptr, [RSP+24]=b_len,
    //       [RSP+16]=tbl_ptr, [RSP+8]=tbl_len (128)
    let bad = x64_new_label(a);
    let do_inv = x64_new_label(a);
    let do_mul = x64_new_label(a);
    let done_ok = x64_new_label(a);

    x64_mov_rm(a, true, R10, RSP, 72); // op
    x64_cmp_ri(a, true, R10, 2);
    x64_jcc(a, CC_A, bad);
    x64_mov_rm(a, true, RAX, RSP, 56); // dst_len
    x64_cmp_ri(a, true, RAX, 256);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 8);  // tbl_len
    x64_cmp_ri(a, true, RAX, 128);
    x64_jcc(a, CC_NE, bad);

    x64_mov_rm(a, true, RDI, RSP, 64); // dst_ptr
    x64_mov_ri32(a, RCX, 1024);
    host_range(a, RDI, RCX, fail);
    x64_add_rr(a, true, RDI, R12);

    x64_mov_rm(a, true, RSI, RSP, 16); // tbl_ptr
    x64_mov_ri32(a, RCX, 512);
    host_range(a, RSI, RCX, fail);
    x64_add_rr(a, true, RSI, R12);

    let chk_op_done = x64_new_label(a);
    x64_cmp_ri(a, true, R10, 2);
    x64_jcc(a, CC_NE, chk_op_done);
    x64_mov_rm(a, true, RAX, RSP, 40); // a_len
    x64_cmp_ri(a, true, RAX, 256);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 24); // b_len
    x64_cmp_ri(a, true, RAX, 256);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, R8, RSP, 48);  // a_ptr
    x64_mov_ri32(a, RCX, 1024);
    host_range(a, R8, RCX, fail);
    x64_add_rr(a, true, R8, R12);
    x64_mov_rm(a, true, R9, RSP, 32);  // b_ptr
    host_range(a, R9, RCX, fail);
    x64_add_rr(a, true, R9, R12);
    x64_bind(a, chk_op_done);

    x64_push(a, RBX);
    x64_push(a, RBP);
    x64_push(a, R13);
    x64_push(a, R14);

    x64_cmp_ri(a, true, R10, 1);
    x64_jcc(a, CC_E, do_inv);
    x64_cmp_ri(a, true, R10, 2);
    x64_jcc(a, CC_E, do_mul);

    // --- op == 0: Forward NTT (CPUID-gated AVX2 8x32-bit for len>=8, baseline scalar for len<8) ---
    let ntt_outer = x64_new_label(a);
    let ntt_mid = x64_new_label(a);
    let ntt_inner = x64_new_label(a);
    let ntt_inner_avx2 = x64_new_label(a);
    let ntt_inner_done = x64_new_label(a);
    let ntt_outer_next = x64_new_label(a);
    let ntt_no_avx2 = x64_new_label(a);
    let ntt_avx2_loaded = x64_new_label(a);
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 2);
    x64_jcc(a, CC_E, ntt_no_avx2);
    x64_mov_ri32(a, RAX, 3329);
    dd_vex_rr(a, false, 1, 1, 0x6e, 9, 0, RAX);
    dd_vex_rr(a, true, 2, 1, 0x58, 9, 0, 9);          // ymm9 = q (3329)
    x64_mov_ri32(a, RAX, 1290167);
    dd_vex_rr(a, false, 1, 1, 0x6e, 10, 0, RAX);
    dd_vex_rr(a, true, 2, 1, 0x58, 10, 0, 10);        // ymm10 = mu (1290167)
    x64_mov_ri32(a, RBP, 1);                          // RBP = has_avx2
    x64_jmp(a, ntt_avx2_loaded);
    x64_bind(a, ntt_no_avx2);
    x64_xor_rr(a, false, RBP, RBP);
    x64_bind(a, ntt_avx2_loaded);

    x64_add_ri(a, true, RSI, 4);        // &MLKEM_ZETAS[1]
    x64_mov_ri32(a, R9, 512);           // len_bytes = 128 * 4
    x64_bind(a, ntt_outer);
    x64_cmp_ri(a, true, R9, 8);
    x64_jcc(a, CC_B, done_ok);
    x64_xor_rr(a, false, R10, R10);     // start_bytes = 0
    x64_bind(a, ntt_mid);
    x64_cmp_ri(a, true, R10, 1024);
    x64_jcc(a, CC_AE, ntt_outer_next);
    x64_mov_rm(a, false, R11, RSI, 0);  // zeta
    x64_add_ri(a, true, RSI, 4);
    x64_mov_rr(a, true, R13, RDI);
    x64_add_rr(a, true, R13, R10);      // p0 = dst + start_bytes
    x64_mov_rr(a, true, R14, R13);
    x64_add_rr(a, true, R14, R9);       // p1 = p0 + len_bytes
    x64_mov_rr(a, true, RBX, R14);      // end0 = p0 + len_bytes
    x64_test_rr(a, false, RBP, RBP);
    x64_jcc(a, CC_E, ntt_inner);
    x64_cmp_ri(a, true, R9, 32);
    x64_jcc(a, CC_B, ntt_inner);
    dd_vex_rr(a, false, 1, 1, 0x6e, 8, 0, R11);
    dd_vex_rr(a, true, 2, 1, 0x58, 8, 0, 8);          // ymm8 = zeta
    x64_bind(a, ntt_inner_avx2);
    dd_vex_rm(a, true, 1, 2, 0x6f, 0, 0, R14, 0);     // ymm0 = f[j+len..+7]
    dd_vex_rr(a, true, 2, 1, 0x40, 0, 0, 8);          // ymm0 = zeta * f[j+len]
    dd_emit_mlkem_reduce_avx2(a, 0, 9, 10, 2, 3);     // ymm0 = t
    dd_vex_rm(a, true, 1, 2, 0x6f, 1, 0, R13, 0);     // ymm1 = f[j..+7]
    dd_vex_rr(a, true, 1, 1, 0xfe, 4, 1, 9);          // ymm4 = f[j] + q
    dd_vex_rr(a, true, 1, 1, 0xfa, 4, 4, 0);          // ymm4 = f[j] + q - t
    dd_emit_mlkem_csub_avx2(a, 4, 9, 2);
    dd_vex_rm(a, true, 1, 2, 0x7f, 4, 0, R14, 0);     // f[j+len] = csub(...)
    dd_vex_rr(a, true, 1, 1, 0xfe, 1, 1, 0);          // ymm1 = f[j] + t
    dd_emit_mlkem_csub_avx2(a, 1, 9, 2);
    dd_vex_rm(a, true, 1, 2, 0x7f, 1, 0, R13, 0);     // f[j] = csub(...)
    x64_add_ri(a, true, R13, 32);
    x64_add_ri(a, true, R14, 32);
    x64_cmp_rr(a, true, R13, RBX);
    x64_jcc(a, CC_B, ntt_inner_avx2);
    x64_jmp(a, ntt_inner_done);

    x64_bind(a, ntt_inner);
    x64_mov_rm(a, false, RAX, R14, 0);  // f[j + len]
    x64_imul_rr(a, false, RAX, R11);    // zeta * f[j + len]
    dd_emit_mlkem_reduce(a, RAX, RCX, RDX); // t in EAX
    x64_mov_rm(a, false, RCX, R13, 0);  // f[j]
    x64_lea_disp_w(a, false, RDX, RCX, 3329);
    x64_sub_rr(a, false, RDX, RAX);     // f[j] + Q - t
    dd_emit_mlkem_csub(a, RDX, R8);
    x64_mov_mr(a, false, R14, 0, RDX);  // f[j + len]
    x64_add_rr(a, false, RCX, RAX);     // f[j] + t
    dd_emit_mlkem_csub(a, RCX, R8);
    x64_mov_mr(a, false, R13, 0, RCX);  // f[j]
    x64_add_ri(a, true, R13, 4);
    x64_add_ri(a, true, R14, 4);
    x64_cmp_rr(a, true, R13, RBX);
    x64_jcc(a, CC_B, ntt_inner);
    x64_bind(a, ntt_inner_done);
    x64_add_rr(a, true, R10, R9);
    x64_add_rr(a, true, R10, R9);       // start += 2 * len
    x64_jmp(a, ntt_mid);
    x64_bind(a, ntt_outer_next);
    x64_shift_imm(a, true, 5, R9, 1);   // len /= 2
    x64_jmp(a, ntt_outer);

    // --- op == 1: Inverse NTT (CPUID-gated AVX2 8x32-bit for len>=8 + final 3303 scale) ---
    x64_bind(a, do_inv);
    let inv_outer = x64_new_label(a);
    let inv_mid = x64_new_label(a);
    let inv_inner = x64_new_label(a);
    let inv_inner_avx2 = x64_new_label(a);
    let inv_inner_done = x64_new_label(a);
    let inv_outer_next = x64_new_label(a);
    let inv_scale = x64_new_label(a);
    let inv_scale_avx2 = x64_new_label(a);
    let inv_scale_loop = x64_new_label(a);
    let inv_no_avx2 = x64_new_label(a);
    let inv_avx2_loaded = x64_new_label(a);
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 2);
    x64_jcc(a, CC_E, inv_no_avx2);
    x64_mov_ri32(a, RAX, 3329);
    dd_vex_rr(a, false, 1, 1, 0x6e, 9, 0, RAX);
    dd_vex_rr(a, true, 2, 1, 0x58, 9, 0, 9);
    x64_mov_ri32(a, RAX, 1290167);
    dd_vex_rr(a, false, 1, 1, 0x6e, 10, 0, RAX);
    dd_vex_rr(a, true, 2, 1, 0x58, 10, 0, 10);
    x64_mov_ri32(a, RBP, 1);
    x64_jmp(a, inv_avx2_loaded);
    x64_bind(a, inv_no_avx2);
    x64_xor_rr(a, false, RBP, RBP);
    x64_bind(a, inv_avx2_loaded);

    x64_add_ri(a, true, RSI, 508);      // &MLKEM_ZETAS[127]
    x64_mov_ri32(a, R9, 8);             // len_bytes = 2 * 4
    x64_bind(a, inv_outer);
    x64_cmp_ri(a, true, R9, 512);
    x64_jcc(a, CC_A, inv_scale);
    x64_xor_rr(a, false, R10, R10);
    x64_bind(a, inv_mid);
    x64_cmp_ri(a, true, R10, 1024);
    x64_jcc(a, CC_AE, inv_outer_next);
    x64_mov_rm(a, false, R11, RSI, 0);  // zeta
    x64_sub_ri(a, true, RSI, 4);
    x64_mov_rr(a, true, R13, RDI);
    x64_add_rr(a, true, R13, R10);
    x64_mov_rr(a, true, R14, R13);
    x64_add_rr(a, true, R14, R9);
    x64_mov_rr(a, true, RBX, R14);
    x64_test_rr(a, false, RBP, RBP);
    x64_jcc(a, CC_E, inv_inner);
    x64_cmp_ri(a, true, R9, 32);
    x64_jcc(a, CC_B, inv_inner);
    dd_vex_rr(a, false, 1, 1, 0x6e, 8, 0, R11);
    dd_vex_rr(a, true, 2, 1, 0x58, 8, 0, 8);          // ymm8 = zeta
    x64_bind(a, inv_inner_avx2);
    dd_vex_rm(a, true, 1, 2, 0x6f, 0, 0, R13, 0);     // ymm0 = t = f[j]
    dd_vex_rm(a, true, 1, 2, 0x6f, 1, 0, R14, 0);     // ymm1 = f[j+len]
    dd_vex_rr(a, true, 1, 1, 0xfe, 4, 0, 1);          // ymm4 = t + f[j+len]
    dd_emit_mlkem_csub_avx2(a, 4, 9, 2);
    dd_vex_rm(a, true, 1, 2, 0x7f, 4, 0, R13, 0);     // f[j] = csub(t + f[j+len])
    dd_vex_rr(a, true, 1, 1, 0xfe, 1, 1, 9);          // f[j+len] + q
    dd_vex_rr(a, true, 1, 1, 0xfa, 1, 1, 0);          // f[j+len] + q - t
    dd_vex_rr(a, true, 2, 1, 0x40, 1, 1, 8);          // zeta * (...)
    dd_emit_mlkem_reduce_avx2(a, 1, 9, 10, 2, 3);
    dd_vex_rm(a, true, 1, 2, 0x7f, 1, 0, R14, 0);     // f[j+len] = reduce(...)
    x64_add_ri(a, true, R13, 32);
    x64_add_ri(a, true, R14, 32);
    x64_cmp_rr(a, true, R13, RBX);
    x64_jcc(a, CC_B, inv_inner_avx2);
    x64_jmp(a, inv_inner_done);

    x64_bind(a, inv_inner);
    x64_mov_rm(a, false, RCX, R13, 0);  // t = f[j]
    x64_mov_rm(a, false, RDX, R14, 0);  // f[j + len]
    x64_mov_rr(a, false, RAX, RCX);
    x64_add_rr(a, false, RAX, RDX);     // t + f[j + len]
    dd_emit_mlkem_csub(a, RAX, R8);
    x64_mov_mr(a, false, R13, 0, RAX);
    x64_add_ri(a, false, RDX, 3329);
    x64_sub_rr(a, false, RDX, RCX);     // f[j + len] + Q - t
    x64_imul_rr(a, false, RDX, R11);    // zeta * (...)
    dd_emit_mlkem_reduce(a, RDX, RAX, R8);
    x64_mov_mr(a, false, R14, 0, RDX);
    x64_add_ri(a, true, R13, 4);
    x64_add_ri(a, true, R14, 4);
    x64_cmp_rr(a, true, R13, RBX);
    x64_jcc(a, CC_B, inv_inner);
    x64_bind(a, inv_inner_done);
    x64_add_rr(a, true, R10, R9);
    x64_add_rr(a, true, R10, R9);
    x64_jmp(a, inv_mid);
    x64_bind(a, inv_outer_next);
    x64_shift_imm(a, true, 4, R9, 1);   // len *= 2
    x64_jmp(a, inv_outer);

    x64_bind(a, inv_scale);
    x64_mov_rr(a, true, R13, RDI);
    x64_lea_disp(a, RBX, RDI, 1024);
    x64_test_rr(a, false, RBP, RBP);
    x64_jcc(a, CC_E, inv_scale_loop);
    x64_mov_ri32(a, RAX, 3303);
    dd_vex_rr(a, false, 1, 1, 0x6e, 8, 0, RAX);
    dd_vex_rr(a, true, 2, 1, 0x58, 8, 0, 8);          // ymm8 = 3303
    x64_bind(a, inv_scale_avx2);
    dd_vex_rm(a, true, 1, 2, 0x6f, 0, 0, R13, 0);
    dd_vex_rr(a, true, 2, 1, 0x40, 0, 0, 8);
    dd_emit_mlkem_reduce_avx2(a, 0, 9, 10, 2, 3);
    dd_vex_rm(a, true, 1, 2, 0x7f, 0, 0, R13, 0);
    x64_add_ri(a, true, R13, 32);
    x64_cmp_rr(a, true, R13, RBX);
    x64_jcc(a, CC_B, inv_scale_avx2);
    x64_jmp(a, done_ok);

    x64_bind(a, inv_scale_loop);
    x64_mov_rm(a, false, RAX, R13, 0);
    x64_imul_rri(a, false, RAX, RAX, 3303); // 128^-1 mod q
    dd_emit_mlkem_reduce(a, RAX, RCX, RDX);
    x64_mov_mr(a, false, R13, 0, RAX);
    x64_add_ri(a, true, R13, 4);
    x64_cmp_rr(a, true, R13, RBX);
    x64_jcc(a, CC_B, inv_scale_loop);
    x64_jmp(a, done_ok);

    // --- op == 2: MultiplyNTTs accumulate (dst += a * b, CPUID-gated AVX2 8-pair SIMD) ---
    x64_bind(a, do_mul);
    let mul_loop = x64_new_label(a);
    let mul_avx2_loop = x64_new_label(a);
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 2);
    x64_jcc(a, CC_E, mul_loop);
    x64_mov_ri32(a, RAX, 3329);
    dd_vex_rr(a, false, 1, 1, 0x6e, 9, 0, RAX);
    dd_vex_rr(a, true, 2, 1, 0x58, 9, 0, 9);          // ymm9 = q
    x64_mov_ri32(a, RAX, 1290167);
    dd_vex_rr(a, false, 1, 1, 0x6e, 10, 0, RAX);
    dd_vex_rr(a, true, 2, 1, 0x58, 10, 0, 10);        // ymm10 = mu
    x64_mov_ri32(a, R10, 16);                         // 16 x 8 pairs = 128 pairs
    x64_bind(a, mul_avx2_loop);
    // Load & deinterleave a0 (ymm0), a1 (ymm1) and b0 (ymm2), b1 (ymm3) in [p0,p1,p4,p5|p2,p3,p6,p7] order
    dd_vex_rm(a, true, 1, 2, 0x6f, 4, 0, R8, 0);
    dd_vex_rm(a, true, 1, 2, 0x6f, 5, 0, R8, 32);
    dd_vex_rr_imm(a, true, 1, 0, 0xc6, 0, 4, 5, 0x88); // ymm0 = a0
    dd_vex_rr_imm(a, true, 1, 0, 0xc6, 1, 4, 5, 0xdd); // ymm1 = a1
    dd_vex_rm(a, true, 1, 2, 0x6f, 4, 0, R9, 0);
    dd_vex_rm(a, true, 1, 2, 0x6f, 5, 0, R9, 32);
    dd_vex_rr_imm(a, true, 1, 0, 0xc6, 2, 4, 5, 0x88); // ymm2 = b0
    dd_vex_rr_imm(a, true, 1, 0, 0xc6, 3, 4, 5, 0xdd); // ymm3 = b1
    dd_vex_rm(a, true, 1, 2, 0x6f, 6, 0, RSI, 0);
    dd_vpermq_rr(a, 6, 6, 0xd8);                      // ymm6 = gamma aligned to [p0,p1,p4,p5|p2,p3,p6,p7]
    // c0 (ymm4) = reduce(a0*b0 + reduce(reduce(a1*b1)*gamma))
    dd_vex_rr(a, true, 2, 1, 0x40, 4, 1, 3);          // a1*b1
    dd_emit_mlkem_reduce_avx2(a, 4, 9, 10, 7, 8);
    dd_vex_rr(a, true, 2, 1, 0x40, 4, 4, 6);          // * gamma
    dd_emit_mlkem_reduce_avx2(a, 4, 9, 10, 7, 8);
    dd_vex_rr(a, true, 2, 1, 0x40, 5, 0, 2);          // a0*b0
    dd_vex_rr(a, true, 1, 1, 0xfe, 4, 4, 5);
    dd_emit_mlkem_reduce_avx2(a, 4, 9, 10, 7, 8);     // ymm4 = c0
    // c1 (ymm5) = reduce(a0*b1 + a1*b0)
    dd_vex_rr(a, true, 2, 1, 0x40, 5, 0, 3);          // a0*b1
    dd_vex_rr(a, true, 2, 1, 0x40, 6, 1, 2);          // a1*b0
    dd_vex_rr(a, true, 1, 1, 0xfe, 5, 5, 6);
    dd_emit_mlkem_reduce_avx2(a, 5, 9, 10, 7, 8);     // ymm5 = c1
    // Accumulate into dst (h0, h1) and reinterleave via vpunpckldq / vpunpckhdq
    dd_vex_rm(a, true, 1, 2, 0x6f, 0, 0, RDI, 0);
    dd_vex_rm(a, true, 1, 2, 0x6f, 1, 0, RDI, 32);
    dd_vex_rr_imm(a, true, 1, 0, 0xc6, 2, 0, 1, 0x88); // ymm2 = h0
    dd_vex_rr_imm(a, true, 1, 0, 0xc6, 3, 0, 1, 0xdd); // ymm3 = h1
    dd_vex_rr(a, true, 1, 1, 0xfe, 2, 2, 4);
    dd_emit_mlkem_csub_avx2(a, 2, 9, 7);
    dd_vex_rr(a, true, 1, 1, 0xfe, 3, 3, 5);
    dd_emit_mlkem_csub_avx2(a, 3, 9, 7);
    dd_vex_rr(a, true, 1, 1, 0x62, 0, 2, 3);          // vpunpckldq -> pairs 0..3
    dd_vex_rr(a, true, 1, 1, 0x6a, 1, 2, 3);          // vpunpckhdq -> pairs 4..7
    dd_vex_rm(a, true, 1, 2, 0x7f, 0, 0, RDI, 0);
    dd_vex_rm(a, true, 1, 2, 0x7f, 1, 0, RDI, 32);
    x64_add_ri(a, true, RDI, 64);
    x64_add_ri(a, true, R8, 64);
    x64_add_ri(a, true, R9, 64);
    x64_add_ri(a, true, RSI, 32);
    x64_sub_ri(a, true, R10, 1);
    x64_jcc(a, CC_NE, mul_avx2_loop);
    x64_jmp(a, done_ok);

    x64_bind(a, mul_loop);
    x64_mov_ri32(a, R10, 128);
    let mul_scalar = x64_new_label(a);
    x64_bind(a, mul_scalar);
    x64_mov_rm(a, false, R11, R8, 0);   // a0
    x64_mov_rm(a, false, R13, R8, 4);   // a1
    x64_mov_rm(a, false, R14, R9, 0);   // b0
    x64_mov_rm(a, false, RBX, R9, 4);   // b1
    // c0 = reduce(a0*b0 + mul(mul(a1, b1), gamma))
    x64_mov_rr(a, false, RAX, R13);
    x64_imul_rr(a, false, RAX, RBX);
    dd_emit_mlkem_reduce(a, RAX, RCX, RDX);
    x64_mov_rm(a, false, RCX, RSI, 0);  // gamma
    x64_imul_rr(a, false, RAX, RCX);
    dd_emit_mlkem_reduce(a, RAX, RCX, RDX);
    x64_mov_rr(a, false, RCX, R11);
    x64_imul_rr(a, false, RCX, R14);
    x64_add_rr(a, false, RAX, RCX);
    dd_emit_mlkem_reduce(a, RAX, RCX, RDX);
    x64_mov_rm(a, false, RCX, RDI, 0);
    x64_add_rr(a, false, RAX, RCX);
    dd_emit_mlkem_csub(a, RAX, RDX);
    x64_mov_mr(a, false, RDI, 0, RAX);
    // c1 = reduce(a0*b1 + a1*b0)
    x64_mov_rr(a, false, RAX, R11);
    x64_imul_rr(a, false, RAX, RBX);
    x64_mov_rr(a, false, RCX, R13);
    x64_imul_rr(a, false, RCX, R14);
    x64_add_rr(a, false, RAX, RCX);
    dd_emit_mlkem_reduce(a, RAX, RCX, RDX);
    x64_mov_rm(a, false, RCX, RDI, 4);
    x64_add_rr(a, false, RAX, RCX);
    dd_emit_mlkem_csub(a, RAX, RDX);
    x64_mov_mr(a, false, RDI, 4, RAX);
    x64_add_ri(a, true, RDI, 8);
    x64_add_ri(a, true, R8, 8);
    x64_add_ri(a, true, R9, 8);
    x64_add_ri(a, true, RSI, 4);
    x64_sub_ri(a, true, R10, 1);
    x64_jcc(a, CC_NE, mul_scalar);

    x64_bind(a, done_ok);
    // Scrub AVX2 YMM regs (when used) and volatile GPRs that held polynomial coefficients
    let skip_ymm_scrub = x64_new_label(a);
    x64_mov_rm(a, false, RAX, R15, GL_FEATURES);
    x64_test_ri(a, false, RAX, 2);
    x64_jcc(a, CC_E, skip_ymm_scrub);
    for r in 11 { dd_vex_rr(a, true, 1, 1, 0xef, r as! u8, r as! u8, r as! u8); }
    a.code.append([0xc5, 0xf8, 0x77]); // vzeroupper
    x64_bind(a, skip_ymm_scrub);
    // Scrub volatile GPRs that held polynomial coefficients or pointers
    x64_xor_rr(a, false, RCX, RCX);
    x64_xor_rr(a, false, RDX, RDX);
    x64_xor_rr(a, false, RSI, RSI);
    x64_xor_rr(a, false, RDI, RDI);
    x64_xor_rr(a, false, R8, R8);
    x64_xor_rr(a, false, R9, R9);
    x64_xor_rr(a, false, R10, R10);
    x64_xor_rr(a, false, R11, R11);
    x64_pop(a, R14);
    x64_pop(a, R13);
    x64_pop(a, RBP);
    x64_pop(a, RBX);
    x64_mov_ri32(a, RAX, 1);
    host_return(a, 9, true);

    x64_bind(a, bad);
    x64_xor_rr(a, false, RAX, RAX);
    host_return(a, 9, true);
    return;
}

fn dd_fast_dd_p256_scalars(a: X64Asm&, fail: i64) {
    // Baseline x86-64 public-only P-256 verification scalar prep:
    // computes w = s^-1 mod n, u1 = e*w mod n, u2 = r*w mod n.
    // Strictly public ECDSA signature/digest inputs only (never called for signing).
    // Args: [RSP+64]=s_ptr, [RSP+56]=s_len (4), [RSP+48]=e_ptr, [RSP+40]=e_len (4),
    //       [RSP+32]=r_ptr, [RSP+24]=r_len (4), [RSP+16]=out_ptr, [RSP+8]=out_len (8)
    let bad = x64_new_label(a);
    let bad_pop = x64_new_label(a);
    let finish = x64_new_label(a);
    let gcd_loop = x64_new_label(a);
    let u_even = x64_new_label(a);
    let u_x_even = x64_new_label(a);
    let u_x_store = x64_new_label(a);
    let v_even = x64_new_label(a);
    let v_y_even = x64_new_label(a);
    let v_y_store = x64_new_label(a);
    let cmp_uv = x64_new_label(a);
    let v_gt_u = x64_new_label(a);
    let store_x = x64_new_label(a);
    let store_y = x64_new_label(a);
    let ret_x = x64_new_label(a);
    let ret_y = x64_new_label(a);
    let got_w = x64_new_label(a);
    let sub_n_mul = x64_new_label(a);

    x64_mov_rm(a, true, RAX, RSP, 56);
    x64_cmp_ri(a, true, RAX, 4);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 40);
    x64_cmp_ri(a, true, RAX, 4);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 24);
    x64_cmp_ri(a, true, RAX, 4);
    x64_jcc(a, CC_NE, bad);
    x64_mov_rm(a, true, RAX, RSP, 8);
    x64_cmp_ri(a, true, RAX, 8);
    x64_jcc(a, CC_NE, bad);

    x64_mov_rm(a, true, RDI, RSP, 64); // s_ptr
    x64_mov_ri32(a, RCX, 32);
    host_range(a, RDI, RCX, fail);
    x64_add_rr(a, true, RDI, R12);

    x64_mov_rm(a, true, RSI, RSP, 48); // e_ptr
    host_range(a, RSI, RCX, fail);
    x64_add_rr(a, true, RSI, R12);

    x64_mov_rm(a, true, R8, RSP, 32);  // r_ptr
    host_range(a, R8, RCX, fail);
    x64_add_rr(a, true, R8, R12);

    x64_mov_rm(a, true, R9, RSP, 16);  // out_ptr
    x64_mov_ri32(a, RCX, 64);
    host_range(a, R9, RCX, fail);
    x64_add_rr(a, true, R9, R12);

    x64_push(a, RBX);
    x64_push(a, RBP);
    x64_push(a, R13);
    x64_push(a, R14);
    x64_sub_ri(a, true, RSP, 288);
    x64_mov_rr(a, true, RBP, RSP);

    // Save pointers and constants in frame:
    // [RBP+0]=u, [RBP+32]=v, [RBP+64]=x, [RBP+96]=y,
    // [RBP+128]=N, [RBP+160]=R2_N, [RBP+192]=w_mont,
    // [RBP+224]=e_ptr, [RBP+232]=r_ptr, [RBP+240]=out_ptr, [RBP+248]=iter_cap
    x64_mov_mr(a, true, RBP, 224, RSI);
    x64_mov_mr(a, true, RBP, 232, R8);
    x64_mov_mr(a, true, RBP, 240, R9);

    x64_mov_ri64(a, RAX, 0xf3b9cac2fc632551); x64_mov_mr(a, true, RBP, 128, RAX);
    x64_mov_ri64(a, RAX, 0xbce6faada7179e84); x64_mov_mr(a, true, RBP, 136, RAX);
    x64_mov_ri64(a, RAX, 0xffffffffffffffff); x64_mov_mr(a, true, RBP, 144, RAX);
    x64_mov_ri64(a, RAX, 0xffffffff00000000); x64_mov_mr(a, true, RBP, 152, RAX);

    x64_mov_ri64(a, RAX, 0x83244c95be79eea2); x64_mov_mr(a, true, RBP, 160, RAX);
    x64_mov_ri64(a, RAX, 0x4699799c49bd6fa6); x64_mov_mr(a, true, RBP, 168, RAX);
    x64_mov_ri64(a, RAX, 0x2845b2392b6bec59); x64_mov_mr(a, true, RBP, 176, RAX);
    x64_mov_ri64(a, RAX, 0x66e12d94f3d95620); x64_mov_mr(a, true, RBP, 184, RAX);

    // Validate 0 < s < N, e < N, 0 < r < N
    dd_emit_is_zero32(a, RDI, 0);
    x64_jcc(a, CC_E, bad_pop);
    dd_emit_cmp_lt_mem256(a, RDI, RBP, 128);
    x64_jcc(a, CC_AE, bad_pop);
    dd_emit_cmp_lt_mem256(a, RSI, RBP, 128);
    x64_jcc(a, CC_AE, bad_pop);
    dd_emit_is_zero32(a, R8, 0);
    x64_jcc(a, CC_E, bad_pop);
    dd_emit_cmp_lt_mem256(a, R8, RBP, 128);
    x64_jcc(a, CC_AE, bad_pop);

    // Initialize u = s, v = N, x = 1, y = 0, iter_cap = 1024
    dd_copy32(a, RBP, 0, RDI, 0);
    dd_copy32(a, RBP, 32, RBP, 128);
    dd_zero32(a, RBP, 64);
    x64_mov_ri32(a, RAX, 1);
    x64_mov_mr(a, true, RBP, 64, RAX);
    dd_zero32(a, RBP, 96);
    x64_mov_ri32(a, RAX, 1024);
    x64_mov_mr(a, true, RBP, 248, RAX);

    // Binary extended GCD mod N
    x64_bind(a, gcd_loop);
    // if u == 1 -> ret_x
    x64_mov_rm(a, true, RAX, RBP, 0);
    x64_sub_ri(a, true, RAX, 1);
    x64_alu_rm(a, true, 0x0b, RAX, RBP, 8);
    x64_alu_rm(a, true, 0x0b, RAX, RBP, 16);
    x64_alu_rm(a, true, 0x0b, RAX, RBP, 24);
    x64_jcc(a, CC_E, ret_x);
    // if v == 1 -> ret_y
    x64_mov_rm(a, true, RAX, RBP, 32);
    x64_sub_ri(a, true, RAX, 1);
    x64_alu_rm(a, true, 0x0b, RAX, RBP, 40);
    x64_alu_rm(a, true, 0x0b, RAX, RBP, 48);
    x64_alu_rm(a, true, 0x0b, RAX, RBP, 56);
    x64_jcc(a, CC_E, ret_y);
    // Bounded iteration cap
    x64_mov_rm(a, true, RAX, RBP, 248);
    x64_sub_ri(a, true, RAX, 1);
    x64_mov_mr(a, true, RBP, 248, RAX);
    x64_jcc(a, CC_L, bad_pop);

    // while (u0 & 1) == 0: u >>= 1; x = (x even ? x : x + N) >> 1
    x64_bind(a, u_even);
    x64_mov_rm(a, true, RAX, RBP, 0);
    x64_test_ri(a, false, RAX, 1);
    x64_jcc(a, CC_NE, v_even);
    x64_mov_rm(a, true, R8, RBP, 0);
    x64_mov_rm(a, true, R9, RBP, 8);
    x64_mov_rm(a, true, R10, RBP, 16);
    x64_mov_rm(a, true, R11, RBP, 24);
    dd_shr1(a, R11); dd_rcr1(a, R10); dd_rcr1(a, R9); dd_rcr1(a, R8);
    x64_mov_mr(a, true, RBP, 0, R8);
    x64_mov_mr(a, true, RBP, 8, R9);
    x64_mov_mr(a, true, RBP, 16, R10);
    x64_mov_mr(a, true, RBP, 24, R11);
    x64_mov_rm(a, true, R8, RBP, 64);
    x64_mov_rm(a, true, R9, RBP, 72);
    x64_mov_rm(a, true, R10, RBP, 80);
    x64_mov_rm(a, true, R11, RBP, 88);
    x64_test_ri(a, false, R8, 1);
    x64_jcc(a, CC_E, u_x_even);
    x64_alu_rm(a, true, 0x03, R8, RBP, 128);
    x64_alu_rm(a, true, 0x13, R9, RBP, 136);
    x64_alu_rm(a, true, 0x13, R10, RBP, 144);
    x64_alu_rm(a, true, 0x13, R11, RBP, 152);
    dd_rcr1(a, R11); dd_rcr1(a, R10); dd_rcr1(a, R9); dd_rcr1(a, R8);
    x64_jmp(a, u_x_store);
    x64_bind(a, u_x_even);
    dd_shr1(a, R11); dd_rcr1(a, R10); dd_rcr1(a, R9); dd_rcr1(a, R8);
    x64_bind(a, u_x_store);
    x64_mov_mr(a, true, RBP, 64, R8);
    x64_mov_mr(a, true, RBP, 72, R9);
    x64_mov_mr(a, true, RBP, 80, R10);
    x64_mov_mr(a, true, RBP, 88, R11);
    x64_jmp(a, u_even);

    // while (v0 & 1) == 0: v >>= 1; y = (y even ? y : y + N) >> 1
    x64_bind(a, v_even);
    x64_mov_rm(a, true, RAX, RBP, 32);
    x64_test_ri(a, false, RAX, 1);
    x64_jcc(a, CC_NE, cmp_uv);
    x64_mov_rm(a, true, R8, RBP, 32);
    x64_mov_rm(a, true, R9, RBP, 40);
    x64_mov_rm(a, true, R10, RBP, 48);
    x64_mov_rm(a, true, R11, RBP, 56);
    dd_shr1(a, R11); dd_rcr1(a, R10); dd_rcr1(a, R9); dd_rcr1(a, R8);
    x64_mov_mr(a, true, RBP, 32, R8);
    x64_mov_mr(a, true, RBP, 40, R9);
    x64_mov_mr(a, true, RBP, 48, R10);
    x64_mov_mr(a, true, RBP, 56, R11);
    x64_mov_rm(a, true, R8, RBP, 96);
    x64_mov_rm(a, true, R9, RBP, 104);
    x64_mov_rm(a, true, R10, RBP, 112);
    x64_mov_rm(a, true, R11, RBP, 120);
    x64_test_ri(a, false, R8, 1);
    x64_jcc(a, CC_E, v_y_even);
    x64_alu_rm(a, true, 0x03, R8, RBP, 128);
    x64_alu_rm(a, true, 0x13, R9, RBP, 136);
    x64_alu_rm(a, true, 0x13, R10, RBP, 144);
    x64_alu_rm(a, true, 0x13, R11, RBP, 152);
    dd_rcr1(a, R11); dd_rcr1(a, R10); dd_rcr1(a, R9); dd_rcr1(a, R8);
    x64_jmp(a, v_y_store);
    x64_bind(a, v_y_even);
    dd_shr1(a, R11); dd_rcr1(a, R10); dd_rcr1(a, R9); dd_rcr1(a, R8);
    x64_bind(a, v_y_store);
    x64_mov_mr(a, true, RBP, 96, R8);
    x64_mov_mr(a, true, RBP, 104, R9);
    x64_mov_mr(a, true, RBP, 112, R10);
    x64_mov_mr(a, true, RBP, 120, R11);
    x64_jmp(a, v_even);

    // Compare u vs v via d = u - v (CF=0 iff u >= v)
    x64_bind(a, cmp_uv);
    x64_mov_rm(a, true, R8, RBP, 0);
    x64_mov_rm(a, true, R9, RBP, 8);
    x64_mov_rm(a, true, R10, RBP, 16);
    x64_mov_rm(a, true, R11, RBP, 24);
    x64_alu_rm(a, true, 0x2b, R8, RBP, 32);
    x64_alu_rm(a, true, 0x1b, R9, RBP, 40);
    x64_alu_rm(a, true, 0x1b, R10, RBP, 48);
    x64_alu_rm(a, true, 0x1b, R11, RBP, 56);
    x64_jcc(a, CC_B, v_gt_u);

    // u >= v: u = d; x = (x - y) mod N
    x64_mov_mr(a, true, RBP, 0, R8);
    x64_mov_mr(a, true, RBP, 8, R9);
    x64_mov_mr(a, true, RBP, 16, R10);
    x64_mov_mr(a, true, RBP, 24, R11);
    x64_mov_rm(a, true, R8, RBP, 64);
    x64_mov_rm(a, true, R9, RBP, 72);
    x64_mov_rm(a, true, R10, RBP, 80);
    x64_mov_rm(a, true, R11, RBP, 88);
    x64_alu_rm(a, true, 0x2b, R8, RBP, 96);
    x64_alu_rm(a, true, 0x1b, R9, RBP, 104);
    x64_alu_rm(a, true, 0x1b, R10, RBP, 112);
    x64_alu_rm(a, true, 0x1b, R11, RBP, 120);
    x64_jcc(a, CC_AE, store_x);
    x64_alu_rm(a, true, 0x03, R8, RBP, 128);
    x64_alu_rm(a, true, 0x13, R9, RBP, 136);
    x64_alu_rm(a, true, 0x13, R10, RBP, 144);
    x64_alu_rm(a, true, 0x13, R11, RBP, 152);
    x64_bind(a, store_x);
    x64_mov_mr(a, true, RBP, 64, R8);
    x64_mov_mr(a, true, RBP, 72, R9);
    x64_mov_mr(a, true, RBP, 80, R10);
    x64_mov_mr(a, true, RBP, 88, R11);
    x64_jmp(a, gcd_loop);

    // v > u: v = v - u; y = (y - x) mod N
    x64_bind(a, v_gt_u);
    x64_mov_rm(a, true, R8, RBP, 32);
    x64_mov_rm(a, true, R9, RBP, 40);
    x64_mov_rm(a, true, R10, RBP, 48);
    x64_mov_rm(a, true, R11, RBP, 56);
    x64_alu_rm(a, true, 0x2b, R8, RBP, 0);
    x64_alu_rm(a, true, 0x1b, R9, RBP, 8);
    x64_alu_rm(a, true, 0x1b, R10, RBP, 16);
    x64_alu_rm(a, true, 0x1b, R11, RBP, 24);
    x64_mov_mr(a, true, RBP, 32, R8);
    x64_mov_mr(a, true, RBP, 40, R9);
    x64_mov_mr(a, true, RBP, 48, R10);
    x64_mov_mr(a, true, RBP, 56, R11);
    x64_mov_rm(a, true, R8, RBP, 96);
    x64_mov_rm(a, true, R9, RBP, 104);
    x64_mov_rm(a, true, R10, RBP, 112);
    x64_mov_rm(a, true, R11, RBP, 120);
    x64_alu_rm(a, true, 0x2b, R8, RBP, 64);
    x64_alu_rm(a, true, 0x1b, R9, RBP, 72);
    x64_alu_rm(a, true, 0x1b, R10, RBP, 80);
    x64_alu_rm(a, true, 0x1b, R11, RBP, 88);
    x64_jcc(a, CC_AE, store_y);
    x64_alu_rm(a, true, 0x03, R8, RBP, 128);
    x64_alu_rm(a, true, 0x13, R9, RBP, 136);
    x64_alu_rm(a, true, 0x13, R10, RBP, 144);
    x64_alu_rm(a, true, 0x13, R11, RBP, 152);
    x64_bind(a, store_y);
    x64_mov_mr(a, true, RBP, 96, R8);
    x64_mov_mr(a, true, RBP, 104, R9);
    x64_mov_mr(a, true, RBP, 112, R10);
    x64_mov_mr(a, true, RBP, 120, R11);
    x64_jmp(a, gcd_loop);

    x64_bind(a, ret_x);
    dd_copy32(a, RBP, 0, RBP, 64);
    x64_jmp(a, got_w);
    x64_bind(a, ret_y);
    dd_copy32(a, RBP, 0, RBP, 96);

    x64_bind(a, got_w);
    // w_mont = mont_n(w, R2_N)
    x64_lea_disp(a, RDI, RBP, 0);
    x64_lea_disp(a, RSI, RBP, 160);
    x64_lea_disp(a, R13, RBP, 192);
    x64_call(a, sub_n_mul);
    // out[0..3] = u1 = mont_n(e, w_mont)
    x64_mov_rm(a, true, RDI, RBP, 224);
    x64_lea_disp(a, RSI, RBP, 192);
    x64_mov_rm(a, true, R13, RBP, 240);
    x64_call(a, sub_n_mul);
    // out[4..7] = u2 = mont_n(r, w_mont)
    x64_mov_rm(a, true, RDI, RBP, 232);
    x64_lea_disp(a, RSI, RBP, 192);
    x64_mov_rm(a, true, R13, RBP, 240);
    x64_add_ri(a, true, R13, 32);
    x64_call(a, sub_n_mul);

    x64_mov_ri32(a, RAX, 1);
    x64_jmp(a, finish);

    x64_bind(a, bad_pop);
    x64_xor_rr(a, false, RAX, RAX);

    x64_bind(a, finish);
    x64_add_ri(a, true, RSP, 288);
    x64_pop(a, R14);
    x64_pop(a, R13);
    x64_pop(a, RBP);
    x64_pop(a, RBX);
    host_return(a, 8, true);

    x64_bind(a, bad);
    x64_xor_rr(a, false, RAX, RAX);
    host_return(a, 8, true);

    // --- Subroutine: 4x64-bit CIOS Montgomery mul [R13] = [RDI]*[RSI]*R^-1 mod N ---
    x64_bind(a, sub_n_mul);
    let no_sub_n = x64_new_label(a);
    for row in 4 {
        let adisp: i32 = (row as i32) * 8;
        if row == 0 {
            x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 0);
            x64_mov_rr(a, true, R8, RAX);     x64_mov_rr(a, true, R9, RDX);

            x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 8);
            x64_add_rr(a, true, R9, RAX);     x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, R10, RDX);

            x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 16);
            x64_add_rr(a, true, R10, RAX);    x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, R11, RDX);

            x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 24);
            x64_add_rr(a, true, R11, RAX);    x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RBX, RDX);
            x64_xor_rr(a, false, RAX, RAX);
            x64_mov_mr(a, true, RBP, 272, RAX); // t5 = 0
        } else {
            x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 0);
            x64_add_rr(a, true, R8, RAX);         x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RCX, RDX);

            x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 8);
            x64_add_rr(a, true, RAX, RCX);        x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, R9, RAX);         x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RCX, RDX);

            x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 16);
            x64_add_rr(a, true, RAX, RCX);        x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, R10, RAX);        x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RCX, RDX);

            x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 24);
            x64_add_rr(a, true, RAX, RCX);        x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, R11, RAX);        x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, RBX, RDX);
            x64_mov_ri32(a, RAX, 0);
            x64_alu_ri(a, true, 2, RAX, 0);
            x64_mov_mr(a, true, RBP, 272, RAX);   // t5 in {0, 1}
        }
        // m = t0 * N0_INV mod 2^64
        x64_mov_ri64(a, R14, 0xccd1c8aaee00bc4f);
        x64_imul_rr(a, true, R14, R8);
        // (t0..t4, t5) += m * N[0..3], then shift right 64 bits
        x64_mov_rr(a, true, RAX, R14); dd_mul_rm(a, RBP, 128);
        x64_add_rr(a, true, R8, RAX);  x64_alu_ri(a, true, 2, RDX, 0);
        x64_mov_rr(a, true, RCX, RDX);

        x64_mov_rr(a, true, RAX, R14); dd_mul_rm(a, RBP, 136);
        x64_add_rr(a, true, RAX, RCX); x64_alu_ri(a, true, 2, RDX, 0);
        x64_add_rr(a, true, R9, RAX);  x64_alu_ri(a, true, 2, RDX, 0);
        x64_mov_rr(a, true, R8, R9);   x64_mov_rr(a, true, RCX, RDX);

        x64_mov_rr(a, true, RAX, R14); dd_mul_rm(a, RBP, 144);
        x64_add_rr(a, true, RAX, RCX); x64_alu_ri(a, true, 2, RDX, 0);
        x64_add_rr(a, true, R10, RAX); x64_alu_ri(a, true, 2, RDX, 0);
        x64_mov_rr(a, true, R9, R10);  x64_mov_rr(a, true, RCX, RDX);

        x64_mov_rr(a, true, RAX, R14); dd_mul_rm(a, RBP, 152);
        x64_add_rr(a, true, RAX, RCX); x64_alu_ri(a, true, 2, RDX, 0);
        x64_add_rr(a, true, R11, RAX); x64_alu_ri(a, true, 2, RDX, 0);
        x64_mov_rr(a, true, R10, R11); x64_mov_rr(a, true, RCX, RDX);

        x64_add_rr(a, true, RBX, RCX);
        x64_mov_rr(a, true, R11, RBX);
        x64_mov_rm(a, true, RBX, RBP, 272);
        x64_alu_ri(a, true, 2, RBX, 0);
    }
    // Conditional subtract N
    x64_mov_rr(a, true, RAX, R8);  x64_alu_rm(a, true, 0x2b, RAX, RBP, 128);
    x64_mov_rr(a, true, RDX, R9);  x64_alu_rm(a, true, 0x1b, RDX, RBP, 136);
    x64_mov_rr(a, true, RCX, R10); x64_alu_rm(a, true, 0x1b, RCX, RBP, 144);
    x64_mov_rr(a, true, R14, R11); x64_alu_rm(a, true, 0x1b, R14, RBP, 152);
    x64_alu_ri(a, true, 3, RBX, 0); // sbb rbx, 0 (CF=1 iff val < N)
    x64_jcc(a, CC_B, no_sub_n);
    x64_mov_rr(a, true, R8, RAX);  x64_mov_rr(a, true, R9, RDX);
    x64_mov_rr(a, true, R10, RCX); x64_mov_rr(a, true, R11, R14);
    x64_bind(a, no_sub_n);
    x64_mov_mr(a, true, R13, 0, R8);
    x64_mov_mr(a, true, R13, 8, R9);
    x64_mov_mr(a, true, R13, 16, R10);
    x64_mov_mr(a, true, R13, 24, R11);
    x64_ret(a);
    return;
}


fn dd_not64(a: X64Asm&, reg: u8) {
    x64_rex(a, true, 0, 0, reg);
    a.code.push(0xf7);
    x64_modrm_reg(a, 2, reg);
}

fn dd_rcr1(a: X64Asm&, reg: u8) {
    x64_rex(a, true, 0, 0, reg);
    a.code.push(0xd1);
    x64_modrm_reg(a, 3, reg);
}

fn dd_shr1(a: X64Asm&, reg: u8) {
    x64_rex(a, true, 0, 0, reg);
    a.code.push(0xd1);
    x64_modrm_reg(a, 5, reg);
}

// Compare 256-bit [ptr] < [base+disp]; sets CF=1 (CC_B) iff strictly less. Clobbers RAX.
fn dd_emit_cmp_lt_mem256(a: X64Asm&, ptr: u8, base: u8, disp: i32) {
    x64_mov_rm(a, true, RAX, ptr, 0);  x64_alu_rm(a, true, 0x2b, RAX, base, disp);
    x64_mov_rm(a, true, RAX, ptr, 8);  x64_alu_rm(a, true, 0x1b, RAX, base, disp + 8);
    x64_mov_rm(a, true, RAX, ptr, 16); x64_alu_rm(a, true, 0x1b, RAX, base, disp + 16);
    x64_mov_rm(a, true, RAX, ptr, 24); x64_alu_rm(a, true, 0x1b, RAX, base, disp + 24);
}

// Constant-time ML-KEM conditional subtract q=3329 (matches mlkem_csub bit-for-bit).
fn dd_emit_mlkem_csub(a: X64Asm&, reg: u8, tmp: u8) {
    x64_sub_ri(a, false, reg, 3329);
    x64_mov_rr(a, false, tmp, reg);
    x64_shift_imm(a, false, 7, tmp, 31); // sar tmp32, 31
    x64_alu_ri(a, false, 4, tmp, 3329);  // and tmp32, 3329
    x64_add_rr(a, false, reg, tmp);
}

// Constant-time ML-KEM Barrett reduction mod q=3329 (matches mlkem_reduce bit-for-bit).
fn dd_emit_mlkem_reduce(a: X64Asm&, xreg: u8, tmp1: u8, tmp2: u8) {
    x64_imul_rri(a, true, tmp1, xreg, 1290167);
    x64_shift_imm(a, true, 5, tmp1, 32);
    x64_imul_rri(a, false, tmp1, tmp1, 3329);
    x64_sub_rr(a, false, xreg, tmp1);
    dd_emit_mlkem_csub(a, xreg, tmp2);
}

fn dd_bswap64(a: X64Asm&, reg: u8) {
    x64_rex(a, true, 0, 0, reg);
    a.code.push(0x0f);
    a.code.push(0xc8 + (reg & 7));
}

fn dd_sha_op(a: X64Asm&, op3: u8, dst: u8, src: u8) {
    if dst >= 8 || src >= 8 { x64_rex(a, false, dst, 0, src); }
    a.code.append([0x0f, 0x38, op3, (0xc0 | ((dst & 7) << 3) | (src & 7)) as! u8]);
}

fn dd_shufps(a: X64Asm&, dst: u8, src: u8, imm: u8) {
    if dst >= 8 || src >= 8 { x64_rex(a, false, dst, 0, src); }
    a.code.append([0x0f, 0xc6, (0xc0 | ((dst & 7) << 3) | (src & 7)) as! u8, imm]);
}

// --- P-256 baseline x86-64 helper emitters (public verification only) ---

fn dd_copy32(a: X64Asm&, dst: u8, doff: i32, src: u8, soff: i32) {
    x64_movdqu_rm(a, 0, src, soff);
    x64_movdqu_rm(a, 1, src, soff + 16);
    x64_movdqu_mr(a, dst, doff, 0);
    x64_movdqu_mr(a, dst, doff + 16, 1);
}

fn dd_copy96(a: X64Asm&, dst: u8, doff: i32, src: u8, soff: i32) {
    dd_copy32(a, dst, doff, src, soff);
    dd_copy32(a, dst, doff + 32, src, soff + 32);
    dd_copy32(a, dst, doff + 64, src, soff + 64);
}

fn dd_zero32(a: X64Asm&, dst: u8, doff: i32) {
    x64_sse_op(a, 0x66, 0xef, 0, 0);
    x64_movdqu_mr(a, dst, doff, 0);
    x64_movdqu_mr(a, dst, doff + 16, 0);
}

fn dd_emit_is_zero32(a: X64Asm&, base: u8, off: i32) {
    x64_mov_rm(a, true, RAX, base, off);
    x64_alu_rm(a, true, 0x0b, RAX, base, off + 8);
    x64_alu_rm(a, true, 0x0b, RAX, base, off + 16);
    x64_alu_rm(a, true, 0x0b, RAX, base, off + 24);
    x64_test_rr(a, true, RAX, RAX);
}

fn dd_call_bin(a: X64Asm&, target: i64, ba: u8, oa: i32, bb: u8, ob: i32, bo: u8, oo: i32) {
    x64_lea_disp(a, RDI, ba, oa);
    x64_lea_disp(a, RSI, bb, ob);
    x64_lea_disp(a, R13, bo, oo);
    x64_call(a, target);
}

fn dd_call_un(a: X64Asm&, target: i64, ba: u8, oa: i32, bo: u8, oo: i32) {
    x64_lea_disp(a, RDI, ba, oa);
    x64_lea_disp(a, R13, bo, oo);
    x64_call(a, target);
}

// 4x64-bit Montgomery squaring [out_reg] = [RDI]^2 * R^-1 mod P (10 mul + zero-mul reduce).
// Uses [RBP+1184..1224] as scratch (free slot inside dd_p256_shamir's stack frame).
fn dd_emit_p256_sqr_body(a: X64Asm&, out_reg: u8) {
    let no_sub = x64_new_label(a);
    // Off-diagonal 6 products into (R8=s1, R9=s2, R10=s3, R11=s4, RBX=s5, RCX=s6, RSI=s7)
    x64_mov_rm(a, true, RAX, RDI, 0);  dd_mul_rm(a, RDI, 8);
    x64_mov_rr(a, true, R8, RAX);      x64_mov_rr(a, true, R9, RDX);

    x64_mov_rm(a, true, RAX, RDI, 0);  dd_mul_rm(a, RDI, 16);
    x64_add_rr(a, true, R9, RAX);      x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R10, RDX);

    x64_mov_rm(a, true, RAX, RDI, 0);  dd_mul_rm(a, RDI, 24);
    x64_add_rr(a, true, R10, RAX);     x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R11, RDX);

    x64_mov_rm(a, true, RAX, RDI, 8);  dd_mul_rm(a, RDI, 16);
    x64_add_rr(a, true, R10, RAX);     x64_alu_rr(a, true, 0x11, R11, RDX);
    x64_mov_ri32(a, RBX, 0);           x64_alu_ri(a, true, 2, RBX, 0);

    x64_mov_rm(a, true, RAX, RDI, 8);  dd_mul_rm(a, RDI, 24);
    x64_add_rr(a, true, R11, RAX);     x64_alu_rr(a, true, 0x11, RBX, RDX);
    x64_mov_ri32(a, RCX, 0);           x64_alu_ri(a, true, 2, RCX, 0);

    x64_mov_rm(a, true, RAX, RDI, 16); dd_mul_rm(a, RDI, 24);
    x64_add_rr(a, true, RBX, RAX);     x64_alu_rr(a, true, 0x11, RCX, RDX);
    x64_mov_ri32(a, RSI, 0);           x64_alu_ri(a, true, 2, RSI, 0);

    // Double off-diagonal sum (s1..s7 *= 2)
    x64_add_rr(a, true, R8, R8);
    x64_alu_rr(a, true, 0x11, R9, R9);
    x64_alu_rr(a, true, 0x11, R10, R10);
    x64_alu_rr(a, true, 0x11, R11, R11);
    x64_alu_rr(a, true, 0x11, RBX, RBX);
    x64_alu_rr(a, true, 0x11, RCX, RCX);
    x64_alu_rr(a, true, 0x11, RSI, RSI);

    // Add 4 diagonal squares a0^2, a1^2, a2^2, a3^2
    x64_mov_rm(a, true, RAX, RDI, 0);  dd_mul_rr(a, RAX);
    x64_mov_mr(a, true, RBP, 1184, RAX); // t0
    x64_add_rr(a, true, R8, RDX);
    x64_alu_ri(a, true, 2, R9, 0);
    x64_alu_ri(a, true, 2, R10, 0);
    x64_alu_ri(a, true, 2, R11, 0);
    x64_alu_ri(a, true, 2, RBX, 0);
    x64_alu_ri(a, true, 2, RCX, 0);
    x64_alu_ri(a, true, 2, RSI, 0);

    x64_mov_rm(a, true, RAX, RDI, 8);  dd_mul_rr(a, RAX);
    x64_add_rr(a, true, R9, RAX);
    x64_alu_rr(a, true, 0x11, R10, RDX);
    x64_alu_ri(a, true, 2, R11, 0);
    x64_alu_ri(a, true, 2, RBX, 0);
    x64_alu_ri(a, true, 2, RCX, 0);
    x64_alu_ri(a, true, 2, RSI, 0);

    x64_mov_rm(a, true, RAX, RDI, 16); dd_mul_rr(a, RAX);
    x64_add_rr(a, true, R11, RAX);
    x64_alu_rr(a, true, 0x11, RBX, RDX);
    x64_alu_ri(a, true, 2, RCX, 0);
    x64_alu_ri(a, true, 2, RSI, 0);

    x64_mov_rm(a, true, RAX, RDI, 24); dd_mul_rr(a, RAX);
    x64_add_rr(a, true, RCX, RAX);
    x64_alu_rr(a, true, 0x11, RSI, RDX);

    // Save T_hi = (t4, t5, t6, t7) to [RBP+1192..1216], move T_lo = (t0..t3) into (R8..R11)
    x64_mov_mr(a, true, RBP, 1192, R11);
    x64_mov_mr(a, true, RBP, 1200, RBX);
    x64_mov_mr(a, true, RBP, 1208, RCX);
    x64_mov_mr(a, true, RBP, 1216, RSI);
    x64_mov_rr(a, true, R11, R10);
    x64_mov_rr(a, true, R10, R9);
    x64_mov_rr(a, true, R9, R8);
    x64_mov_rm(a, true, R8, RBP, 1184);
    x64_xor_rr(a, false, RBX, RBX);
    x64_xor_rr(a, false, RCX, RCX);

    // 4-step zero-multiply P-256 Montgomery reduction on T_lo -> M = (R8..R11, RBX)
    for _ in 4 {
        x64_mov_rr(a, true, RAX, R8); x64_shift_imm(a, true, 4, RAX, 32);
        x64_mov_rr(a, true, RDX, R8); x64_shift_imm(a, true, 5, RDX, 32);
        x64_add_rr(a, true, R9, RAX);
        x64_alu_rr(a, true, 0x11, R10, RDX);
        x64_alu_ri(a, true, 2, R11, 0);
        x64_alu_ri(a, true, 2, RBX, 0);
        x64_alu_ri(a, true, 2, RCX, 0);
        x64_add_rr(a, true, R11, R8);
        x64_alu_rr(a, true, 0x11, RBX, R8);
        x64_alu_ri(a, true, 2, RCX, 0);
        x64_sub_rr(a, true, R11, RAX);
        x64_alu_rr(a, true, 0x19, RBX, RDX);
        x64_alu_ri(a, true, 3, RCX, 0);
        x64_mov_rr(a, true, R8, R9); x64_mov_rr(a, true, R9, R10);
        x64_mov_rr(a, true, R10, R11); x64_mov_rr(a, true, R11, RBX);
        x64_mov_rr(a, true, RBX, RCX);
        x64_xor_rr(a, false, RCX, RCX);
    }

    // Add T_hi to M: S = T_hi + M < 2*P
    x64_alu_rm(a, true, 0x03, R8, RBP, 1192);
    x64_alu_rm(a, true, 0x13, R9, RBP, 1200);
    x64_alu_rm(a, true, 0x13, R10, RBP, 1208);
    x64_alu_rm(a, true, 0x13, R11, RBP, 1216);
    x64_alu_ri(a, true, 2, RBX, 0);

    // Conditional subtract P
    x64_mov_ri64(a, RDI, 0x00000000ffffffff);
    x64_mov_ri64(a, RSI, 0xffffffff00000001);
    x64_mov_rr(a, true, RAX, R8);  x64_alu_ri(a, true, 5, RAX, -1);
    x64_mov_rr(a, true, RDX, R9);  x64_alu_rr(a, true, 0x19, RDX, RDI);
    x64_mov_rr(a, true, RCX, R10); x64_alu_ri(a, true, 3, RCX, 0);
    x64_mov_rr(a, true, RDI, R11); x64_alu_rr(a, true, 0x19, RDI, RSI);
    x64_alu_ri(a, true, 3, RBX, 0);
    x64_jcc(a, CC_B, no_sub);
    x64_mov_rr(a, true, R8, RAX); x64_mov_rr(a, true, R9, RDX);
    x64_mov_rr(a, true, R10, RCX); x64_mov_rr(a, true, R11, RDI);
    x64_bind(a, no_sub);
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

fn dd_emit_p256_mul_body(a: X64Asm&, out_reg: u8) {
    let no_sub = x64_new_label(a);
    for row in 4 {
        let adisp: i32 = (row as i32) * 8;
        if row == 0 {
            x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 0);
            x64_mov_rr(a, true, R8, RAX); x64_mov_rr(a, true, R9, RDX);

            x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 8);
            x64_add_rr(a, true, R9, RAX); x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, R10, RDX);

            x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 16);
            x64_add_rr(a, true, R10, RAX); x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, R11, RDX);

            x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 24);
            x64_add_rr(a, true, R11, RAX); x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RBX, RDX);
            x64_xor_rr(a, false, RCX, RCX);
        } else {
            x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 0);
            x64_add_rr(a, true, R8, RAX); x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RCX, RDX);

            x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 8);
            x64_add_rr(a, true, RAX, RCX); x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, R9, RAX); x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RCX, RDX);

            x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 16);
            x64_add_rr(a, true, RAX, RCX); x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, R10, RAX); x64_alu_ri(a, true, 2, RDX, 0);
            x64_mov_rr(a, true, RCX, RDX);

            x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 24);
            x64_add_rr(a, true, RAX, RCX); x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, R11, RAX); x64_alu_ri(a, true, 2, RDX, 0);
            x64_add_rr(a, true, RBX, RDX);
            x64_mov_ri32(a, RCX, 0);
            x64_alu_ri(a, true, 2, RCX, 0);
        }
        x64_mov_rr(a, true, RAX, R8); x64_shift_imm(a, true, 4, RAX, 32);
        x64_mov_rr(a, true, RDX, R8); x64_shift_imm(a, true, 5, RDX, 32);
        x64_add_rr(a, true, R9, RAX);
        x64_alu_rr(a, true, 0x11, R10, RDX);
        x64_alu_ri(a, true, 2, R11, 0);
        x64_alu_ri(a, true, 2, RBX, 0);
        x64_alu_ri(a, true, 2, RCX, 0);
        x64_add_rr(a, true, R11, R8);
        x64_alu_rr(a, true, 0x11, RBX, R8);
        x64_alu_ri(a, true, 2, RCX, 0);
        x64_sub_rr(a, true, R11, RAX);
        x64_alu_rr(a, true, 0x19, RBX, RDX);
        x64_alu_ri(a, true, 3, RCX, 0);
        x64_mov_rr(a, true, R8, R9); x64_mov_rr(a, true, R9, R10);
        x64_mov_rr(a, true, R10, R11); x64_mov_rr(a, true, R11, RBX);
        x64_mov_rr(a, true, RBX, RCX);
    }
    x64_mov_ri64(a, RDI, 0x00000000ffffffff);
    x64_mov_ri64(a, RSI, 0xffffffff00000001);
    x64_mov_rr(a, true, RAX, R8);  x64_alu_ri(a, true, 5, RAX, -1);
    x64_mov_rr(a, true, RDX, R9);  x64_alu_rr(a, true, 0x19, RDX, RDI);
    x64_mov_rr(a, true, RCX, R10); x64_alu_ri(a, true, 3, RCX, 0);
    x64_mov_rr(a, true, RDI, R11); x64_alu_rr(a, true, 0x19, RDI, RSI);
    x64_alu_ri(a, true, 3, RBX, 0);
    x64_jcc(a, CC_B, no_sub);
    x64_mov_rr(a, true, R8, RAX); x64_mov_rr(a, true, R9, RDX);
    x64_mov_rr(a, true, R10, RCX); x64_mov_rr(a, true, R11, RDI);
    x64_bind(a, no_sub);
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

// Branchless P-256 reduce of (R8..R11, RBX) mod P (clobbers RAX, RDX, RCX, RDI, RSI).
fn dd_emit_p256_csub_regs(a: X64Asm&) {
    x64_mov_ri64(a, RDI, 0x00000000ffffffff);
    x64_mov_ri64(a, RSI, 0xffffffff00000001);
    x64_mov_rr(a, true, RAX, R8);  x64_alu_ri(a, true, 5, RAX, -1);
    x64_mov_rr(a, true, RDX, R9);  x64_alu_rr(a, true, 0x19, RDX, RDI);
    x64_mov_rr(a, true, RCX, R10); x64_alu_ri(a, true, 3, RCX, 0);
    x64_mov_rr(a, true, RDI, R11); x64_alu_rr(a, true, 0x19, RDI, RSI);
    x64_alu_ri(a, true, 3, RBX, 0);
    dd_cmov64(a, 0x43, R8, RAX);   // cmovae
    dd_cmov64(a, 0x43, R9, RDX);
    dd_cmov64(a, 0x43, R10, RCX);
    dd_cmov64(a, 0x43, R11, RDI);
}

fn dd_emit_p256_add_body(a: X64Asm&, out_reg: u8) {
    x64_mov_rm(a, true, R8, RDI, 0);
    x64_mov_rm(a, true, R9, RDI, 8);
    x64_mov_rm(a, true, R10, RDI, 16);
    x64_mov_rm(a, true, R11, RDI, 24);
    x64_mov_rm(a, true, RAX, RSI, 0);  x64_add_rr(a, true, R8, RAX);
    x64_mov_rm(a, true, RAX, RSI, 8);  x64_alu_rr(a, true, 0x11, R9, RAX);
    x64_mov_rm(a, true, RAX, RSI, 16); x64_alu_rr(a, true, 0x11, R10, RAX);
    x64_mov_rm(a, true, RAX, RSI, 24); x64_alu_rr(a, true, 0x11, R11, RAX);
    x64_mov_ri32(a, RBX, 0);           x64_alu_ri(a, true, 2, RBX, 0);
    dd_emit_p256_csub_regs(a);
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

fn dd_emit_p256_dbln_body(a: X64Asm&, out_reg: u8, times: i64) {
    x64_mov_rm(a, true, R8, RDI, 0);
    x64_mov_rm(a, true, R9, RDI, 8);
    x64_mov_rm(a, true, R10, RDI, 16);
    x64_mov_rm(a, true, R11, RDI, 24);
    for _ in times {
        x64_add_rr(a, true, R8, R8);
        x64_alu_rr(a, true, 0x11, R9, R9);
        x64_alu_rr(a, true, 0x11, R10, R10);
        x64_alu_rr(a, true, 0x11, R11, R11);
        x64_mov_ri32(a, RBX, 0);
        x64_alu_ri(a, true, 2, RBX, 0);
        dd_emit_p256_csub_regs(a);
    }
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

fn dd_emit_p256_tri_body(a: X64Asm&, out_reg: u8) {
    // Save RDI in [RBP+1184] (scratch unused during tri) -> compute 2*x + x in registers.
    x64_mov_mr(a, true, RBP, 1184, RDI);
    x64_mov_rm(a, true, R8, RDI, 0);
    x64_mov_rm(a, true, R9, RDI, 8);
    x64_mov_rm(a, true, R10, RDI, 16);
    x64_mov_rm(a, true, R11, RDI, 24);
    x64_add_rr(a, true, R8, R8);
    x64_alu_rr(a, true, 0x11, R9, R9);
    x64_alu_rr(a, true, 0x11, R10, R10);
    x64_alu_rr(a, true, 0x11, R11, R11);
    x64_mov_ri32(a, RBX, 0);
    x64_alu_ri(a, true, 2, RBX, 0);
    dd_emit_p256_csub_regs(a);
    x64_mov_rm(a, true, RSI, RBP, 1184);
    x64_mov_rm(a, true, RAX, RSI, 0);  x64_add_rr(a, true, R8, RAX);
    x64_mov_rm(a, true, RAX, RSI, 8);  x64_alu_rr(a, true, 0x11, R9, RAX);
    x64_mov_rm(a, true, RAX, RSI, 16); x64_alu_rr(a, true, 0x11, R10, RAX);
    x64_mov_rm(a, true, RAX, RSI, 24); x64_alu_rr(a, true, 0x11, R11, RAX);
    x64_mov_ri32(a, RBX, 0);           x64_alu_ri(a, true, 2, RBX, 0);
    dd_emit_p256_csub_regs(a);
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

fn dd_emit_p256_sub_body(a: X64Asm&, out_reg: u8) {
    x64_mov_rm(a, true, R8, RDI, 0);
    x64_mov_rm(a, true, R9, RDI, 8);
    x64_mov_rm(a, true, R10, RDI, 16);
    x64_mov_rm(a, true, R11, RDI, 24);
    x64_mov_rm(a, true, RAX, RSI, 0);  x64_sub_rr(a, true, R8, RAX);
    x64_mov_rm(a, true, RAX, RSI, 8);  x64_alu_rr(a, true, 0x19, R9, RAX);
    x64_mov_rm(a, true, RAX, RSI, 16); x64_alu_rr(a, true, 0x19, R10, RAX);
    x64_mov_rm(a, true, RAX, RSI, 24); x64_alu_rr(a, true, 0x19, R11, RAX);
    x64_alu_rr(a, true, 0x19, RBX, RBX); // RBX = -1 iff borrow, 0 otherwise
    x64_mov_ri64(a, RSI, 0x00000000ffffffff);
    x64_mov_rr(a, true, RAX, R8);  x64_alu_ri(a, true, 0, RAX, -1);
    x64_mov_rr(a, true, RDX, R9);  x64_alu_rr(a, true, 0x11, RDX, RSI);
    x64_mov_rr(a, true, RCX, R10); x64_alu_ri(a, true, 2, RCX, 0);
    x64_mov_ri64(a, RSI, 0xffffffff00000001);
    x64_mov_rr(a, true, RDI, R11); x64_alu_rr(a, true, 0x11, RDI, RSI);
    x64_test_rr(a, true, RBX, RBX);
    dd_cmov64(a, 0x45, R8, RAX);   // cmovne
    dd_cmov64(a, 0x45, R9, RDX);
    dd_cmov64(a, 0x45, R10, RCX);
    dd_cmov64(a, 0x45, R11, RDI);
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

fn dd_emit_p256_neg_body(a: X64Asm&, out_reg: u8) {
    let store_zero = x64_new_label(a);
    let done = x64_new_label(a);
    x64_mov_rm(a, true, R8, RDI, 0);
    x64_mov_rm(a, true, R9, RDI, 8);
    x64_mov_rm(a, true, R10, RDI, 16);
    x64_mov_rm(a, true, R11, RDI, 24);
    x64_mov_rr(a, true, RAX, R8);
    x64_or_rr(a, true, RAX, R9);
    x64_or_rr(a, true, RAX, R10);
    x64_or_rr(a, true, RAX, R11);
    x64_jcc(a, CC_E, store_zero);
    x64_mov_ri64(a, RAX, 0xffffffffffffffff); x64_sub_rr(a, true, RAX, R8);
    x64_mov_ri64(a, RDX, 0x00000000ffffffff); x64_alu_rr(a, true, 0x19, RDX, R9);
    x64_mov_ri32(a, RCX, 0);                  x64_alu_rr(a, true, 0x19, RCX, R10);
    x64_mov_ri64(a, RSI, 0xffffffff00000001); x64_alu_rr(a, true, 0x19, RSI, R11);
    x64_mov_mr(a, true, out_reg, 0, RAX);
    x64_mov_mr(a, true, out_reg, 8, RDX);
    x64_mov_mr(a, true, out_reg, 16, RCX);
    x64_mov_mr(a, true, out_reg, 24, RSI);
    x64_jmp(a, done);
    x64_bind(a, store_zero);
    x64_mov_mr(a, true, out_reg, 0, RAX);
    x64_mov_mr(a, true, out_reg, 8, RAX);
    x64_mov_mr(a, true, out_reg, 16, RAX);
    x64_mov_mr(a, true, out_reg, 24, RAX);
    x64_bind(a, done);
}

// --- X25519 constant-time 4x64-bit GF(2^255 - 19) emitters ---

fn dd_call_sqn(a: X64Asm&, target: i64, ba: u8, oa: i32, bo: u8, oo: i32, cnt: i32) {
    x64_lea_disp(a, RDI, ba, oa);
    x64_lea_disp(a, R13, bo, oo);
    x64_mov_ri32(a, R14, cnt as! u32);
    x64_call(a, target);
}

fn dd_emit_fe25519_add_body(a: X64Asm&, out_reg: u8) {
    x64_mov_rm(a, true, R8, RDI, 0);
    x64_mov_rm(a, true, R9, RDI, 8);
    x64_mov_rm(a, true, R10, RDI, 16);
    x64_mov_rm(a, true, R11, RDI, 24);
    x64_alu_rm(a, true, 0x03, R8, RSI, 0);
    x64_alu_rm(a, true, 0x13, R9, RSI, 8);
    x64_alu_rm(a, true, 0x13, R10, RSI, 16);
    x64_alu_rm(a, true, 0x13, R11, RSI, 24);
    x64_mov_ri32(a, RAX, 0);
    x64_mov_ri32(a, RDX, 38);
    x64_cmovcc(a, true, CC_B, RAX, RDX);
    x64_add_rr(a, true, R8, RAX);
    x64_alu_ri(a, true, 2, R9, 0);
    x64_alu_ri(a, true, 2, R10, 0);
    x64_alu_ri(a, true, 2, R11, 0);
    x64_mov_ri32(a, RAX, 0);
    x64_cmovcc(a, true, CC_B, RAX, RDX);
    x64_add_rr(a, true, R8, RAX);
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

fn dd_emit_fe25519_sub_body(a: X64Asm&, out_reg: u8) {
    x64_mov_rm(a, true, R8, RDI, 0);
    x64_mov_rm(a, true, R9, RDI, 8);
    x64_mov_rm(a, true, R10, RDI, 16);
    x64_mov_rm(a, true, R11, RDI, 24);
    x64_alu_rm(a, true, 0x2b, R8, RSI, 0);  // sub r8, [rsi+0]
    x64_alu_rm(a, true, 0x1b, R9, RSI, 8);  // sbb r9, [rsi+8]
    x64_alu_rm(a, true, 0x1b, R10, RSI, 16);
    x64_alu_rm(a, true, 0x1b, R11, RSI, 24);
    x64_mov_ri32(a, RAX, 0);
    x64_mov_ri32(a, RDX, 38);
    x64_cmovcc(a, true, CC_B, RAX, RDX);
    x64_sub_rr(a, true, R8, RAX);
    x64_alu_ri(a, true, 3, R9, 0);
    x64_alu_ri(a, true, 3, R10, 0);
    x64_alu_ri(a, true, 3, R11, 0);
    x64_mov_ri32(a, RAX, 0);
    x64_cmovcc(a, true, CC_B, RAX, RDX);
    x64_sub_rr(a, true, R8, RAX);
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

// Reduce 512-bit product: T_lo=[RBP+576..607], T_hi=(R9,R10,R11,RBX) -> [out_reg].
fn dd_emit_fe25519_reduce_high(a: X64Asm&, out_reg: u8) {
    x64_mov_ri32(a, RSI, 38);
    // r0 = t0 + 38*t4
    x64_mov_rr(a, true, RAX, R9);  dd_mul_rr(a, RSI);
    x64_alu_rm(a, true, 0x03, RAX, RBP, 576);
    x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R8, RAX);  x64_mov_rr(a, true, RCX, RDX);
    // r1 = t1 + 38*t5 + c
    x64_mov_rr(a, true, RAX, R10); dd_mul_rr(a, RSI);
    x64_add_rr(a, true, RAX, RCX); x64_alu_ri(a, true, 2, RDX, 0);
    x64_alu_rm(a, true, 0x03, RAX, RBP, 584);
    x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R9, RAX);  x64_mov_rr(a, true, RCX, RDX);
    // r2 = t2 + 38*t6 + c
    x64_mov_rr(a, true, RAX, R11); dd_mul_rr(a, RSI);
    x64_add_rr(a, true, RAX, RCX); x64_alu_ri(a, true, 2, RDX, 0);
    x64_alu_rm(a, true, 0x03, RAX, RBP, 592);
    x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R10, RAX); x64_mov_rr(a, true, RCX, RDX);
    // r3 = t3 + 38*t7 + c, r4 in RBX (<= 38)
    x64_mov_rr(a, true, RAX, RBX); dd_mul_rr(a, RSI);
    x64_add_rr(a, true, RAX, RCX); x64_alu_ri(a, true, 2, RDX, 0);
    x64_alu_rm(a, true, 0x03, RAX, RBP, 600);
    x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R11, RAX); x64_mov_rr(a, true, RBX, RDX);
    // Fold r4 (<= 38): (r0..r3) += 38*r4; single carry wrap
    x64_mov_rr(a, true, RAX, RBX); dd_mul_rr(a, RSI);
    x64_add_rr(a, true, R8, RAX);
    x64_alu_ri(a, true, 2, R9, 0);
    x64_alu_ri(a, true, 2, R10, 0);
    x64_alu_ri(a, true, 2, R11, 0);
    x64_mov_ri32(a, RAX, 0);
    x64_cmovcc(a, true, CC_B, RAX, RSI);
    x64_add_rr(a, true, R8, RAX);
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

fn dd_emit_fe25519_mul_body(a: X64Asm&, out_reg: u8) {
    // Row 0: a0 * b[0..3] -> (R8=t0, R9, R10, R11, RBX)
    x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 0);
    x64_mov_rr(a, true, R8, RAX);     x64_mov_rr(a, true, R9, RDX);

    x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 8);
    x64_add_rr(a, true, R9, RAX);     x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R10, RDX);

    x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 16);
    x64_add_rr(a, true, R10, RAX);    x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R11, RDX);

    x64_mov_rm(a, true, RAX, RDI, 0); dd_mul_rm(a, RSI, 24);
    x64_add_rr(a, true, R11, RAX);    x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, RBX, RDX);

    x64_mov_mr(a, true, RBP, 576, R8); // t0
    x64_mov_rr(a, true, R8, R9);  x64_mov_rr(a, true, R9, R10);
    x64_mov_rr(a, true, R10, R11); x64_mov_rr(a, true, R11, RBX);

    // Rows 1, 2, 3
    for row in 1..4 {
        let adisp: i32 = (row as i32) * 8;
        x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 0);
        x64_add_rr(a, true, R8, RAX);         x64_alu_ri(a, true, 2, RDX, 0);
        x64_mov_rr(a, true, RCX, RDX);

        x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 8);
        x64_add_rr(a, true, RAX, RCX);        x64_alu_ri(a, true, 2, RDX, 0);
        x64_add_rr(a, true, R9, RAX);         x64_alu_ri(a, true, 2, RDX, 0);
        x64_mov_rr(a, true, RCX, RDX);

        x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 16);
        x64_add_rr(a, true, RAX, RCX);        x64_alu_ri(a, true, 2, RDX, 0);
        x64_add_rr(a, true, R10, RAX);        x64_alu_ri(a, true, 2, RDX, 0);
        x64_mov_rr(a, true, RCX, RDX);

        x64_mov_rm(a, true, RAX, RDI, adisp); dd_mul_rm(a, RSI, 24);
        x64_add_rr(a, true, RAX, RCX);        x64_alu_ri(a, true, 2, RDX, 0);
        x64_add_rr(a, true, R11, RAX);        x64_alu_ri(a, true, 2, RDX, 0);
        x64_mov_rr(a, true, RBX, RDX);

        x64_mov_mr(a, true, RBP, 576 + adisp, R8); // t1, t2, t3
        if row < 3 {
            x64_mov_rr(a, true, R8, R9);  x64_mov_rr(a, true, R9, R10);
            x64_mov_rr(a, true, R10, R11); x64_mov_rr(a, true, R11, RBX);
        }
    }
    dd_emit_fe25519_reduce_high(a, out_reg);
}

fn dd_emit_fe25519_sqr_body(a: X64Asm&, out_reg: u8) {
    // 6 off-diagonal products into (R8=s1, R9=s2, R10=s3, R11=s4, RBX=s5, RCX=s6, RSI=s7)
    x64_mov_rm(a, true, RAX, RDI, 0);  dd_mul_rm(a, RDI, 8);
    x64_mov_rr(a, true, R8, RAX);      x64_mov_rr(a, true, R9, RDX);

    x64_mov_rm(a, true, RAX, RDI, 0);  dd_mul_rm(a, RDI, 16);
    x64_add_rr(a, true, R9, RAX);      x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R10, RDX);

    x64_mov_rm(a, true, RAX, RDI, 0);  dd_mul_rm(a, RDI, 24);
    x64_add_rr(a, true, R10, RAX);     x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R11, RDX);

    x64_mov_rm(a, true, RAX, RDI, 8);  dd_mul_rm(a, RDI, 16);
    x64_add_rr(a, true, R10, RAX);     x64_alu_rr(a, true, 0x11, R11, RDX);
    x64_mov_ri32(a, RBX, 0);           x64_alu_ri(a, true, 2, RBX, 0);

    x64_mov_rm(a, true, RAX, RDI, 8);  dd_mul_rm(a, RDI, 24);
    x64_add_rr(a, true, R11, RAX);     x64_alu_rr(a, true, 0x11, RBX, RDX);
    x64_mov_ri32(a, RCX, 0);           x64_alu_ri(a, true, 2, RCX, 0);

    x64_mov_rm(a, true, RAX, RDI, 16); dd_mul_rm(a, RDI, 24);
    x64_add_rr(a, true, RBX, RAX);     x64_alu_rr(a, true, 0x11, RCX, RDX);
    x64_mov_ri32(a, RSI, 0);           x64_alu_ri(a, true, 2, RSI, 0);

    // Double off-diagonal sum
    x64_add_rr(a, true, R8, R8);
    x64_alu_rr(a, true, 0x11, R9, R9);
    x64_alu_rr(a, true, 0x11, R10, R10);
    x64_alu_rr(a, true, 0x11, R11, R11);
    x64_alu_rr(a, true, 0x11, RBX, RBX);
    x64_alu_rr(a, true, 0x11, RCX, RCX);
    x64_alu_rr(a, true, 0x11, RSI, RSI);

    // Add 4 diagonal squares
    x64_mov_rm(a, true, RAX, RDI, 0);  dd_mul_rr(a, RAX);
    x64_mov_mr(a, true, RBP, 576, RAX); // t0
    x64_add_rr(a, true, R8, RDX);
    x64_alu_ri(a, true, 2, R9, 0);
    x64_alu_ri(a, true, 2, R10, 0);
    x64_alu_ri(a, true, 2, R11, 0);
    x64_alu_ri(a, true, 2, RBX, 0);
    x64_alu_ri(a, true, 2, RCX, 0);
    x64_alu_ri(a, true, 2, RSI, 0);

    x64_mov_rm(a, true, RAX, RDI, 8);  dd_mul_rr(a, RAX);
    x64_add_rr(a, true, R9, RAX);
    x64_alu_rr(a, true, 0x11, R10, RDX);
    x64_alu_ri(a, true, 2, R11, 0);
    x64_alu_ri(a, true, 2, RBX, 0);
    x64_alu_ri(a, true, 2, RCX, 0);
    x64_alu_ri(a, true, 2, RSI, 0);

    x64_mov_rm(a, true, RAX, RDI, 16); dd_mul_rr(a, RAX);
    x64_add_rr(a, true, R11, RAX);
    x64_alu_rr(a, true, 0x11, RBX, RDX);
    x64_alu_ri(a, true, 2, RCX, 0);
    x64_alu_ri(a, true, 2, RSI, 0);

    x64_mov_rm(a, true, RAX, RDI, 24); dd_mul_rr(a, RAX);
    x64_add_rr(a, true, RCX, RAX);
    x64_alu_rr(a, true, 0x11, RSI, RDX);

    // Save t1..t3, move t4..t7 into (R9, R10, R11, RBX)
    x64_mov_mr(a, true, RBP, 584, R8);
    x64_mov_mr(a, true, RBP, 592, R9);
    x64_mov_mr(a, true, RBP, 600, R10);
    x64_mov_rr(a, true, R9, R11);
    x64_mov_rr(a, true, R10, RBX);
    x64_mov_rr(a, true, R11, RCX);
    x64_mov_rr(a, true, RBX, RSI);
    dd_emit_fe25519_reduce_high(a, out_reg);
}

fn dd_emit_fe25519_a24_body(a: X64Asm&, out_reg: u8) {
    x64_mov_ri32(a, RSI, 121665);
    x64_mov_rm(a, true, RAX, RDI, 0);  dd_mul_rr(a, RSI);
    x64_mov_rr(a, true, R8, RAX);      x64_mov_rr(a, true, RCX, RDX);
    x64_mov_rm(a, true, RAX, RDI, 8);  dd_mul_rr(a, RSI);
    x64_add_rr(a, true, RAX, RCX);     x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R9, RAX);      x64_mov_rr(a, true, RCX, RDX);
    x64_mov_rm(a, true, RAX, RDI, 16); dd_mul_rr(a, RSI);
    x64_add_rr(a, true, RAX, RCX);     x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R10, RAX);     x64_mov_rr(a, true, RCX, RDX);
    x64_mov_rm(a, true, RAX, RDI, 24); dd_mul_rr(a, RSI);
    x64_add_rr(a, true, RAX, RCX);     x64_alu_ri(a, true, 2, RDX, 0);
    x64_mov_rr(a, true, R11, RAX);     x64_mov_rr(a, true, RBX, RDX);
    // Fold carry RBX (<= 121665) by 38
    x64_mov_ri32(a, RSI, 38);
    x64_mov_rr(a, true, RAX, RBX);     dd_mul_rr(a, RSI);
    x64_add_rr(a, true, R8, RAX);
    x64_alu_ri(a, true, 2, R9, 0);
    x64_alu_ri(a, true, 2, R10, 0);
    x64_alu_ri(a, true, 2, R11, 0);
    x64_mov_ri32(a, RAX, 0);
    x64_cmovcc(a, true, CC_B, RAX, RSI);
    x64_add_rr(a, true, R8, RAX);
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

// Shared P-256 zero-multiply Montgomery reduction + branchless conditional subtract P.
// Expects T_lo in (R8..R11) and T_hi at [RBP+1192..1216].
fn dd_emit_p256_mont_reduce_and_store(a: X64Asm&, out_reg: u8) {
    x64_xor_rr(a, false, RBX, RBX);
    x64_xor_rr(a, false, RCX, RCX);
    for _ in 4 {
        x64_mov_rr(a, true, RAX, R8); x64_shift_imm(a, true, 4, RAX, 32);
        x64_mov_rr(a, true, RDX, R8); x64_shift_imm(a, true, 5, RDX, 32);
        x64_add_rr(a, true, R9, RAX);
        x64_alu_rr(a, true, 0x11, R10, RDX);
        x64_alu_ri(a, true, 2, R11, 0);
        x64_alu_ri(a, true, 2, RBX, 0);
        x64_alu_ri(a, true, 2, RCX, 0);
        x64_add_rr(a, true, R11, R8);
        x64_alu_rr(a, true, 0x11, RBX, R8);
        x64_alu_ri(a, true, 2, RCX, 0);
        x64_sub_rr(a, true, R11, RAX);
        x64_alu_rr(a, true, 0x19, RBX, RDX);
        x64_alu_ri(a, true, 3, RCX, 0);
        x64_mov_rr(a, true, R8, R9); x64_mov_rr(a, true, R9, R10);
        x64_mov_rr(a, true, R10, R11); x64_mov_rr(a, true, R11, RBX);
        x64_mov_rr(a, true, RBX, RCX);
        x64_xor_rr(a, false, RCX, RCX);
    }
    x64_alu_rm(a, true, 0x03, R8, RBP, 1192);
    x64_alu_rm(a, true, 0x13, R9, RBP, 1200);
    x64_alu_rm(a, true, 0x13, R10, RBP, 1208);
    x64_alu_rm(a, true, 0x13, R11, RBP, 1216);
    x64_alu_ri(a, true, 2, RBX, 0);
    dd_emit_p256_csub_regs(a);
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

// CPUID-gated BMI2+ADX register-rotated P-256 Montgomery reduction + branchless csub.
// Uses p = (2^96 - 1) + P3*2^192 with P3 = [RBP+1176] = 0xffffffff00000001.
// Expects T_lo in (R8..R11) and T_hi at [RBP+1192..1216].
fn dd_emit_p256_mont_reduce_adx_and_store(a: X64Asm&, out_reg: u8) {
    let ring: u8[5] = [R8, R9, R10, R11, RBX];
    x64_xor_rr(a, false, RBX, RBX);
    for round in 4 {
        let s0 = ring[round];
        let s1 = ring[(round + 1) % 5];
        let s2 = ring[(round + 2) % 5];
        let s3 = ring[(round + 3) % 5];
        let s4 = ring[(round + 4) % 5];
        x64_mov_rr(a, true, RDX, s0);
        x64_mov_rr(a, true, RAX, RDX); x64_shift_imm(a, true, 4, RAX, 32);
        x64_mov_rr(a, true, RCX, RDX); x64_shift_imm(a, true, 5, RCX, 32);
        x64_add_rr(a, true, s1, RAX);
        x64_alu_rr(a, true, 0x11, s2, RCX);
        dd_mulx_rm(a, RCX, RAX, RBP, 1176); // RCX:RAX = m * P3 (CF unchanged)
        x64_alu_rr(a, true, 0x11, s3, RAX);
        x64_alu_rr(a, true, 0x11, s4, RCX);
        x64_mov_ri32(a, s0, 0);
        x64_alu_ri(a, true, 2, s0, 0);
    }
    // After 4 rotations: reduced T_lo*R^-1 sits in (RBX, R8, R9, R10), carry in R11.
    x64_alu_rm(a, true, 0x03, RBX, RBP, 1192);
    x64_alu_rm(a, true, 0x13, R8, RBP, 1200);
    x64_alu_rm(a, true, 0x13, R9, RBP, 1208);
    x64_alu_rm(a, true, 0x13, R10, RBP, 1216);
    x64_alu_ri(a, true, 2, R11, 0);
    x64_mov_ri64(a, RDI, 0x00000000ffffffff);
    x64_mov_ri64(a, RSI, 0xffffffff00000001);
    x64_mov_rr(a, true, RAX, RBX); x64_alu_ri(a, true, 5, RAX, -1);
    x64_mov_rr(a, true, RDX, R8);  x64_alu_rr(a, true, 0x19, RDX, RDI);
    x64_mov_rr(a, true, RCX, R9);  x64_alu_ri(a, true, 3, RCX, 0);
    x64_mov_rr(a, true, RDI, R10); x64_alu_rr(a, true, 0x19, RDI, RSI);
    x64_alu_ri(a, true, 3, R11, 0);
    dd_cmov64(a, 0x43, RBX, RAX);
    dd_cmov64(a, 0x43, R8, RDX);
    dd_cmov64(a, 0x43, R9, RCX);
    dd_cmov64(a, 0x43, R10, RDI);
    x64_mov_mr(a, true, out_reg, 0, RBX);
    x64_mov_mr(a, true, out_reg, 8, R8);
    x64_mov_mr(a, true, out_reg, 16, R9);
    x64_mov_mr(a, true, out_reg, 24, R10);
}

// CPUID-gated BMI2+ADX zero-spill in-register CIOS 4x64-bit Montgomery multiply mod P-256
// (public verification only). Keeps all 5 accumulator limbs in rotating registers
// (R8, R9, R10, R11, RBX) across all 4 rows with zero stack traffic.
fn dd_emit_p256_mul_adx_body(a: X64Asm&, out_reg: u8, p3_base: u8, p3_disp: i32) {
    let ring: u8[5] = [R8, R9, R10, R11, RBX];
    for row in 4 {
        let t0 = ring[row];
        let t1 = ring[(row + 1) % 5];
        let t2 = ring[(row + 2) % 5];
        let t3 = ring[(row + 3) % 5];
        let t4 = ring[(row + 4) % 5];
        if row == 0 {
            x64_mov_rm(a, true, RDX, RDI, 0);
            dd_mulx_rm(a, t1, t0, RSI, 0);
            dd_mulx_rm(a, t2, RAX, RSI, 8);  x64_add_rr(a, true, t1, RAX);
            dd_mulx_rm(a, t3, RAX, RSI, 16); x64_alu_rr(a, true, 0x11, t2, RAX);
            dd_mulx_rm(a, t4, RAX, RSI, 24); x64_alu_rr(a, true, 0x11, t3, RAX);
            x64_alu_ri(a, true, 2, t4, 0);
            x64_xor_rr(a, false, RAX, RAX); // t5 = 0
        } else {
            x64_mov_rm(a, true, RDX, RDI, (row as i32) * 8);
            x64_xor_rr(a, false, RAX, RAX); // CF = 0, OF = 0
            dd_mulx_rm(a, RCX, RAX, RSI, 0);  dd_adcx_rr(a, t0, RAX); dd_adox_rr(a, t1, RCX);
            dd_mulx_rm(a, RCX, RAX, RSI, 8);  dd_adcx_rr(a, t1, RAX); dd_adox_rr(a, t2, RCX);
            dd_mulx_rm(a, RCX, RAX, RSI, 16); dd_adcx_rr(a, t2, RAX); dd_adox_rr(a, t3, RCX);
            dd_mulx_rm(a, RCX, RAX, RSI, 24); dd_adcx_rr(a, t3, RAX); dd_adox_rr(a, t4, RCX);
            x64_mov_ri32(a, RAX, 0);          // preserves CF and OF
            dd_adcx_rr(a, t4, RAX);           // propagate final CF into t4
            x64_mov_ri32(a, RCX, 0);          // preserves CF and OF
            dd_adox_rr(a, RAX, RCX);          // RAX = final OF
            dd_adcx_rr(a, RAX, RCX);          // RAX = t5 in {0, 1}
        }
        // Immediate P-256 Montgomery reduction of m = t0 using P = (2^96 - 1) + P3*2^192:
        // (t5, t4, t3, t2, t1) += (m<<32) + (m>>32)*2^64 + (m*P3)*2^128; save t5 in t0.
        x64_mov_rr(a, true, RDX, t0);
        x64_mov_rr(a, true, t0, RAX);
        x64_mov_rr(a, true, RAX, RDX); x64_shift_imm(a, true, 4, RAX, 32);
        x64_mov_rr(a, true, RCX, RDX); x64_shift_imm(a, true, 5, RCX, 32);
        x64_add_rr(a, true, t1, RAX);
        x64_alu_rr(a, true, 0x11, t2, RCX);
        dd_mulx_rm(a, RCX, RAX, p3_base, p3_disp); // RCX:RAX = m * P3 (CF unchanged)
        x64_alu_rr(a, true, 0x11, t3, RAX);
        x64_alu_rr(a, true, 0x11, t4, RCX);
        x64_alu_ri(a, true, 2, t0, 0);
    }
    // After 4 rotations: result sits in (RBX, R8, R9, R10), carry in R11 in {0, 1}.
    x64_mov_ri64(a, RDI, 0x00000000ffffffff);
    x64_mov_ri64(a, RSI, 0xffffffff00000001);
    x64_mov_rr(a, true, RAX, RBX); x64_alu_ri(a, true, 5, RAX, -1);
    x64_mov_rr(a, true, RDX, R8);  x64_alu_rr(a, true, 0x19, RDX, RDI);
    x64_mov_rr(a, true, RCX, R9);  x64_alu_ri(a, true, 3, RCX, 0);
    x64_mov_rr(a, true, RDI, R10); x64_alu_rr(a, true, 0x19, RDI, RSI);
    x64_alu_ri(a, true, 3, R11, 0);
    dd_cmov64(a, 0x43, RBX, RAX);
    dd_cmov64(a, 0x43, R8, RDX);
    dd_cmov64(a, 0x43, R9, RCX);
    dd_cmov64(a, 0x43, R10, RDI);
    x64_mov_mr(a, true, out_reg, 0, RBX);
    x64_mov_mr(a, true, out_reg, 8, R8);
    x64_mov_mr(a, true, out_reg, 16, R9);
    x64_mov_mr(a, true, out_reg, 24, R10);
}

// Shared BMI2+ADX 4x64-bit squaring: writes t0 to [RBP+t0_off] and t1..t7 into
// (R8, R9, R10, R11, RBX, RCX, RSI). Strictly branchless / constant-time.
fn dd_emit_sqr512_adx(a: X64Asm&, t0_off: i32) {
    // a0 * (a1, a2, a3)
    x64_mov_rm(a, true, RDX, RDI, 0);
    dd_mulx_rm(a, R9, R8, RDI, 8);
    dd_mulx_rm(a, R10, RAX, RDI, 16); x64_add_rr(a, true, R9, RAX);
    dd_mulx_rm(a, R11, RAX, RDI, 24); x64_alu_rr(a, true, 0x11, R10, RAX);
    x64_alu_ri(a, true, 2, R11, 0);

    // a1 * (a2, a3) with dual carry chains; propagate s5 overflow into s6 (RCX)
    x64_mov_rm(a, true, RDX, RDI, 8);
    x64_xor_rr(a, false, RCX, RCX); // RCX = 0, CF = 0, OF = 0
    dd_mulx_rm(a, RSI, RAX, RDI, 16);
    dd_adcx_rr(a, R10, RAX);
    dd_adox_rr(a, R11, RSI);
    dd_mulx_rm(a, RBX, RAX, RDI, 24);
    dd_adcx_rr(a, R11, RAX);
    dd_adcx_rr(a, RBX, RCX);
    dd_adox_rr(a, RBX, RCX);
    dd_adox_rr(a, RCX, RCX);        // RCX = OF in {0, 1}

    // a2 * a3 into (RBX, RCX, RSI)
    x64_mov_rm(a, true, RDX, RDI, 16);
    dd_mulx_rm(a, RSI, RAX, RDI, 24);
    x64_add_rr(a, true, RBX, RAX);
    x64_alu_rr(a, true, 0x11, RCX, RSI);
    x64_mov_ri32(a, RSI, 0);
    x64_alu_ri(a, true, 2, RSI, 0);

    // Fused 2 * off_diag (CF via adcx) + diagonal squares (OF via adox)
    x64_xor_rr(a, false, RAX, RAX); // CF = 0, OF = 0
    x64_mov_rm(a, true, RDX, RDI, 0);  dd_mulx_rm(a, RAX, RDX, RDI, 0);
    x64_mov_mr(a, true, RBP, t0_off, RDX); // t0
    dd_adcx_rr(a, R8, R8);   dd_adox_rr(a, R8, RAX);

    x64_mov_rm(a, true, RDX, RDI, 8);  dd_mulx_rm(a, RAX, RDX, RDI, 8);
    dd_adcx_rr(a, R9, R9);   dd_adox_rr(a, R9, RDX);
    dd_adcx_rr(a, R10, R10); dd_adox_rr(a, R10, RAX);

    x64_mov_rm(a, true, RDX, RDI, 16); dd_mulx_rm(a, RAX, RDX, RDI, 16);
    dd_adcx_rr(a, R11, R11); dd_adox_rr(a, R11, RDX);
    dd_adcx_rr(a, RBX, RBX); dd_adox_rr(a, RBX, RAX);

    x64_mov_rm(a, true, RDX, RDI, 24); dd_mulx_rm(a, RAX, RDX, RDI, 24);
    dd_adcx_rr(a, RCX, RCX); dd_adox_rr(a, RCX, RDX);
    dd_adcx_rr(a, RSI, RSI); dd_adox_rr(a, RSI, RAX);
}

// CPUID-gated BMI2+ADX 4x64-bit Montgomery squaring mod P-256 (public verification only).
fn dd_emit_p256_sqr_adx_body(a: X64Asm&, out_reg: u8) {
    dd_emit_sqr512_adx(a, 1184);
    x64_mov_mr(a, true, RBP, 1192, R11);
    x64_mov_mr(a, true, RBP, 1200, RBX);
    x64_mov_mr(a, true, RBP, 1208, RCX);
    x64_mov_mr(a, true, RBP, 1216, RSI);
    x64_mov_rr(a, true, R11, R10);
    x64_mov_rr(a, true, R10, R9);
    x64_mov_rr(a, true, R9, R8);
    x64_mov_rm(a, true, R8, RBP, 1184);
    dd_emit_p256_mont_reduce_adx_and_store(a, out_reg);
}

// CPUID-gated BMI2+ADX constant-time Fe25519 512->256 reduction:
// T_lo=[RBP+576..607], T_hi=(R9, R10, R11, RBX) -> [out_reg].
fn dd_emit_fe25519_reduce_high_adx(a: X64Asm&, out_reg: u8) {
    x64_mov_ri32(a, RDX, 38);
    dd_mulx_rr(a, RSI, R8, R9);   // RSI:R8  = 38 * t4
    dd_mulx_rr(a, RCX, R9, R10);  // RCX:R9  = 38 * t5
    dd_mulx_rr(a, RDI, R10, R11); // RDI:R10 = 38 * t6
    dd_mulx_rr(a, RAX, R11, RBX); // RAX:R11 = 38 * t7
    x64_xor_rr(a, false, RBX, RBX); // RBX = 0, CF = 0, OF = 0
    x64_mov_rm(a, true, RDX, RBP, 576); dd_adcx_rr(a, R8, RDX);
    x64_mov_rm(a, true, RDX, RBP, 584); dd_adox_rr(a, R9, RSI);  dd_adcx_rr(a, R9, RDX);
    x64_mov_rm(a, true, RDX, RBP, 592); dd_adox_rr(a, R10, RCX); dd_adcx_rr(a, R10, RDX);
    x64_mov_rm(a, true, RDX, RBP, 600); dd_adox_rr(a, R11, RDI); dd_adcx_rr(a, R11, RDX);
    dd_adox_rr(a, RAX, RBX);
    dd_adcx_rr(a, RAX, RBX);      // RAX = r4 <= 38
    // Fold r4 by 38 with single branchless carry wrap
    x64_mov_ri32(a, RSI, 38);
    x64_mov_rr(a, true, RDX, RAX);
    dd_mulx_rr(a, RCX, RAX, RSI); // RAX = 38 * r4 <= 1444
    x64_add_rr(a, true, R8, RAX);
    x64_alu_ri(a, true, 2, R9, 0);
    x64_alu_ri(a, true, 2, R10, 0);
    x64_alu_ri(a, true, 2, R11, 0);
    x64_mov_ri32(a, RAX, 0);
    x64_cmovcc(a, true, CC_B, RAX, RSI);
    x64_add_rr(a, true, R8, RAX);
    x64_mov_mr(a, true, out_reg, 0, R8);
    x64_mov_mr(a, true, out_reg, 8, R9);
    x64_mov_mr(a, true, out_reg, 16, R10);
    x64_mov_mr(a, true, out_reg, 24, R11);
}

// CPUID-gated BMI2+ADX strictly constant-time Fe25519 multiply.
fn dd_emit_fe25519_mul_adx_body(a: X64Asm&, out_reg: u8) {
    x64_mov_rm(a, true, RDX, RDI, 0);
    dd_mulx_rm(a, R9, R8, RSI, 0);
    x64_mov_mr(a, true, RBP, 576, R8); // t0
    dd_mulx_rm(a, R10, RAX, RSI, 8);  x64_add_rr(a, true, R9, RAX);
    dd_mulx_rm(a, R11, RAX, RSI, 16); x64_alu_rr(a, true, 0x11, R10, RAX);
    dd_mulx_rm(a, RBX, RAX, RSI, 24); x64_alu_rr(a, true, 0x11, R11, RAX);
    x64_alu_ri(a, true, 2, RBX, 0);

    let ring: u8[5] = [R9, R10, R11, RBX, R8];
    for row in 1..4 {
        let b = row - 1;
        let s0 = ring[b % 5];
        let s1 = ring[(b + 1) % 5];
        let s2 = ring[(b + 2) % 5];
        let s3 = ring[(b + 3) % 5];
        let s4 = ring[(b + 4) % 5];
        x64_mov_rm(a, true, RDX, RDI, (row as i32) * 8);
        x64_xor_rr(a, false, RCX, RCX);
        dd_mulx_rm(a, RAX, s4, RSI, 0);
        dd_adcx_rr(a, s0, s4);
        dd_adox_rr(a, s1, RAX);
        x64_mov_mr(a, true, RBP, 576 + (row as i32) * 8, s0); // t1, t2, t3
        dd_mulx_rm(a, RAX, s0, RSI, 8);
        dd_adcx_rr(a, s1, s0);
        dd_adox_rr(a, s2, RAX);
        dd_mulx_rm(a, RAX, s0, RSI, 16);
        dd_adcx_rr(a, s2, s0);
        dd_adox_rr(a, s3, RAX);
        dd_mulx_rm(a, s4, s0, RSI, 24);
        dd_adcx_rr(a, s3, s0);
        dd_adcx_rr(a, s4, RCX);
        dd_adox_rr(a, s4, RCX);
    }
    // Move T_hi (RBX, R8, R9, R10) -> (R9, R10, R11, RBX)
    x64_mov_rr(a, true, RAX, RBX);
    x64_mov_rr(a, true, RBX, R10);
    x64_mov_rr(a, true, R11, R9);
    x64_mov_rr(a, true, R10, R8);
    x64_mov_rr(a, true, R9, RAX);
    dd_emit_fe25519_reduce_high_adx(a, out_reg);
}

// CPUID-gated BMI2+ADX strictly constant-time Fe25519 squaring.
fn dd_emit_fe25519_sqr_adx_body(a: X64Asm&, out_reg: u8) {
    dd_emit_sqr512_adx(a, 576);
    x64_mov_mr(a, true, RBP, 584, R8);
    x64_mov_mr(a, true, RBP, 592, R9);
    x64_mov_mr(a, true, RBP, 600, R10);
    x64_mov_rr(a, true, R9, R11);
    x64_mov_rr(a, true, R10, RBX);
    x64_mov_rr(a, true, R11, RCX);
    x64_mov_rr(a, true, RBX, RSI);
    dd_emit_fe25519_reduce_high_adx(a, out_reg);
}
