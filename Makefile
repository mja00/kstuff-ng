PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk

include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

.DEFAULT_GOAL := all
.DELETE_ON_ERROR:

CFLAGS += -Wall -Werror -Os -g0
# Emit header/.inc dependencies so edits to included files rebuild their
# consumers. Without this, editing e.g. src/fpkg/fpkg_profiles.inc silently
# leaves a stale object linked into kstuff.elf.
CFLAGS += -MMD -MP
FPKG_FW_14_PLUS ?= 1
FPKG_RESUME_TIMEOUT_US ?= 60000000
KSTUFF_OBS ?= 0
KSTUFF_RIK_PROBE ?= 0
# 14.xx: build the KELF trap path without ring-0 single-step (the hypervisor never returns a kernel #DB)
KSTUFF_KELF_NO_TF ?= 1
KSTUFF_DIAG_SKIP_SHELLCORE ?= 0
# Pause after each load marker so klog survives a panic; costs ~7 s per load
KSTUFF_DIAG_SLOW ?= $(KSTUFF_RIK_PROBE)
# 14.xx no-TF only: FPKG verifyImage via SblPfs:sx owner poisoning (P1) plus return-address hijack (P2)
KSTUFF_FPKG_P2 ?= 1
ifneq ($(KSTUFF_FPKG_P2),0)
ifeq ($(KSTUFF_KELF_NO_TF),0)
$(error KSTUFF_FPKG_P2 requires KSTUFF_KELF_NO_TF=1)
endif
endif
# 14.xx no-TF only: FSELF authmgr emulation via "auth sm sx" owner poisoning (P3)
KSTUFF_FSELF_P3 ?= 1
ifneq ($(KSTUFF_FSELF_P3),0)
ifeq ($(KSTUFF_KELF_NO_TF),0)
$(error KSTUFF_FSELF_P3 requires KSTUFF_KELF_NO_TF=1)
endif
endif
# Diagnostic P3 variant: FSELF loadSelfSegment/decryptSelfBlock/decryptMultipleSelfBlocks fail in place (no copy, no SAMU)
KSTUFF_FSELF_P3_DENY ?= 0
# 14.xx no-TF only: UELF writes P2/P3 event lines ("kstuff-k: ...") straight into the kernel msgbuf; on by default with P2 or P3
ifneq ($(KSTUFF_FPKG_P2)$(KSTUFF_FSELF_P3),00)
KSTUFF_KLOGK ?= 1
else
KSTUFF_KLOGK ?= 0
endif
ifneq ($(KSTUFF_KLOGK),0)
ifeq ($(KSTUFF_KELF_NO_TF),0)
$(error KSTUFF_KLOGK requires KSTUFF_KELF_NO_TF=1)
endif
endif
KSTUFF_FSELF_P3_NOXO ?= 1
CPPFLAGS += -Iinclude -Isrc/core -Isrc/uelf -Isrc/ldr -Isrc/fpkg -DKSTUFF_OBS=$(KSTUFF_OBS) -DFPKG_ENABLE_FW_14_PLUS=$(FPKG_FW_14_PLUS) -DFPKG_RESUME_TIMEOUT_US=$(FPKG_RESUME_TIMEOUT_US) -DKSTUFF_RIK_PROBE=$(KSTUFF_RIK_PROBE) -DKSTUFF_KELF_NO_TF=$(KSTUFF_KELF_NO_TF) -DKSTUFF_FPKG_P2=$(KSTUFF_FPKG_P2) -DKSTUFF_FSELF_P3=$(KSTUFF_FSELF_P3) -DKSTUFF_FSELF_P3_DENY=$(KSTUFF_FSELF_P3_DENY) -DKSTUFF_FSELF_P3_NOXO=$(KSTUFF_FSELF_P3_NOXO) -DKSTUFF_KLOGK=$(KSTUFF_KLOGK) -DKSTUFF_DIAG_SKIP_SHELLCORE=$(KSTUFF_DIAG_SKIP_SHELLCORE)
CPPFLAGS += -DKSTUFF_DIAG_SLOW=$(KSTUFF_DIAG_SLOW)
ifneq ($(KSTUFF_KELF_NO_TF),0)
KELF_ASFLAGS := -DKELF_NO_TF
endif

ifneq ($(KSTUFF_OBS),0)
ifneq ($(KSTUFF_OBS),1)
$(error KSTUFF_OBS must be 0 or 1)
endif
endif
ifneq ($(FPKG_FW_14_PLUS),0)
ifneq ($(FPKG_FW_14_PLUS),1)
$(error FPKG_FW_14_PLUS must be 0 or 1)
endif
endif

BUILD_CONFIG := .build-config

.PHONY: FORCE
FORCE:

$(BUILD_CONFIG): FORCE
	@set -e; tmp=$$(mktemp "$@.XXXXXX"); trap 'rm -f "$$tmp"' EXIT; \
	printf 'KSTUFF_OBS=%s\nFPKG_FW_14_PLUS=%s\nFPKG_RESUME_TIMEOUT_US=%s\nCFLAGS=%s\nCPPFLAGS=%s\nUELF_OPT=%s\nUELF_ARCH=%s\n' \
		"$(KSTUFF_OBS)" "$(FPKG_FW_14_PLUS)" "$(FPKG_RESUME_TIMEOUT_US)" "$(CFLAGS)" "$(CPPFLAGS)" "$(UELF_OPT)" "$(UELF_ARCH)" > "$$tmp"; \
	if ! cmp -s "$$tmp" "$@"; then mv -f "$$tmp" "$@"; fi
 
SRC := $(shell find src -name '*.c' -not -path 'src/uelf/*')

OBJS := $(SRC:.c=.o)
OBJS += src/core/end_shim.o

FREESTANDING := src/r0run.o src/core/shellcore_hooks/fpkg_mount_blob.o src/core/shellcore_hooks/fpkg_resume_blob.o

FPKG_BUILD := build/fpkg
FPKG_MSGBUF_IMAGES := $(FPKG_BUILD)/fpkg_bootstrap_worker.bin
FPKG_EMBED_OBJ := $(FPKG_BUILD)/fpkg_msgbuf_embed.o
FPKG_WRITE_IMAGES := $(FPKG_BUILD)/fpkg_bootstrap_worker.bin
FPKG_WRITE_OBJ := $(FPKG_BUILD)/fpkg_write_embed.o
FPKG_ALIAS_IMAGES := $(FPKG_BUILD)/fpkg_alias_worker.bin
FPKG_ALIAS_OBJ := $(FPKG_BUILD)/fpkg_alias_embed.o

YASM   ?= yasm
NASM   ?= nasm
HOSTCC ?= gcc
HOSTAR    ?= ar
HOSTSTRIP ?= strip

HOSTOBJCOPY ?= objcopy

FPKG_A53_CC := $(PS5_PAYLOAD_SDK)/bin/prospero-clang
FPKG_A53_LD ?= $(PS5_PAYLOAD_SDK)/bin/clang -fuse-ld=lld -Wl,--image-base=0
FPKG_A53_OBJCOPY := $(PS5_PAYLOAD_SDK)/bin/llvm-objcopy

UELF_OPT   ?= -O3
UELF_ARCH  ?= -march=znver2 -mtune=znver2

LDLIBS := -lkernel \
          -lSceSystemService \
          -lSceUserService \
          -lsqlite3

all: kstuff.elf

kstuff.elf: $(OBJS) $(FREESTANDING) $(FPKG_EMBED_OBJ) $(FPKG_WRITE_OBJ) $(FPKG_ALIAS_OBJ) Makefile
	$(CC) -o $@ $(OBJS) $(FREESTANDING) $(FPKG_EMBED_OBJ) $(FPKG_WRITE_OBJ) $(FPKG_ALIAS_OBJ) $(LDLIBS) -Wl,-s

%.o: %.c $(BUILD_CONFIG)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

CORE_CFLAGS := $(CFLAGS) -O0 -fno-stack-protector -ffunction-sections -fdata-sections -fno-unwind-tables -fno-asynchronous-unwind-tables
src/core/%.o: src/core/%.c $(BUILD_CONFIG)
	$(CC) $(CPPFLAGS) $(CORE_CFLAGS) -Wno-unused-function -Wno-unused-variable -Wno-parentheses -Wno-format -Wno-string-plus-int -c -o $@ $<
src/structs.inc: src/structs-ps5.inc
	cp $< $@

src/kelf.o: src/kelf.asm src/kelf_notf.inc src/structs.inc $(BUILD_CONFIG)
	$(YASM) -f elf64 -g dwarf2 $(KELF_ASFLAGS) $< -o $@

src/kelf: src/kelf.o
	$(HOSTCC) -nostdlib -shared $< -o $@

src/blob_embed.o: src/blob_embed.c src/kelf src/uelf/uelf.bin $(BUILD_CONFIG)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

src/r0run.o: src/r0run.asm
	$(YASM) -f elf64 -o $@ $<

src/core/shellcore_hooks/fpkg_mount.bin: src/core/shellcore_hooks/fpkg_mount.asm $(BUILD_CONFIG)
	$(YASM) -DKSTUFF_OBS=$(KSTUFF_OBS) -f bin $< -o $@
	@test $$(wc -c < $@) -le $$((0x4000)) || (echo "fpkg_mount.bin exceeds the ShellCore wrapper mapping"; rm -f $@; false)

src/core/shellcore_hooks/fpkg_mount_blob.o: src/core/shellcore_hooks/fpkg_mount_blob.asm src/core/shellcore_hooks/fpkg_mount.bin
	$(YASM) -f elf64 $< -o $@
	
src/core/shellcore_hooks/fpkg_resume.bin: src/core/shellcore_hooks/fpkg_resume.asm $(BUILD_CONFIG)
	$(YASM) -DFPKG_RESUME_TIMEOUT_US=$(FPKG_RESUME_TIMEOUT_US) -f bin $< -o $@
	@test $$(wc -c < $@) -le $$((0x4000)) || (echo "fpkg_resume.bin exceeds the ShellCore wrapper mapping"; rm -f $@; false)

src/core/shellcore_hooks/fpkg_resume_blob.o: src/core/shellcore_hooks/fpkg_resume_blob.asm src/core/shellcore_hooks/fpkg_resume.bin
	$(YASM) -f elf64 $< -o $@

$(FPKG_BUILD):
	mkdir -p $@

$(FPKG_EMBED_OBJ): src/fpkg/fpkg_msgbuf_embed.S src/fpkg/fpkg_msgbuf_embed.inc $(FPKG_MSGBUF_IMAGES) $(BUILD_CONFIG) | $(FPKG_BUILD)
	$(CC) $(CPPFLAGS) -DFPKG_WORKER_OUT=$(FPKG_BUILD) -c $< -o $@

$(FPKG_BUILD)/fpkg_bootstrap_worker.bin: src/fpkg/fpkg_bootstrap_worker.S src/fpkg/fpkg_bootstrap_layout.h | $(FPKG_BUILD)
	$(FPKG_A53_CC) --target=aarch64-none-elf -Isrc/fpkg -x assembler-with-cpp -c $< -o $(FPKG_BUILD)/fpkg_bootstrap_worker.o
	$(FPKG_A53_LD) --target=aarch64-none-elf -Wl,-e,fpkg_write_blob_start -Wl,-Ttext,0 -nostdlib -o $(FPKG_BUILD)/fpkg_bootstrap_worker.elf $(FPKG_BUILD)/fpkg_bootstrap_worker.o
	$(FPKG_A53_OBJCOPY) -O binary --only-section=.text $(FPKG_BUILD)/fpkg_bootstrap_worker.elf $@
	@test $$(wc -c < $@) -eq 912

$(FPKG_WRITE_OBJ): src/fpkg/fpkg_write_embed.S $(FPKG_WRITE_IMAGES) $(BUILD_CONFIG) | $(FPKG_BUILD)
	$(CC) $(CPPFLAGS) -DFPKG_BUILD_OUT=$(FPKG_BUILD) -c $< -o $@

$(FPKG_ALIAS_OBJ): src/fpkg/fpkg_alias_embed.S $(FPKG_ALIAS_IMAGES) $(BUILD_CONFIG) | $(FPKG_BUILD)
	$(CC) $(CPPFLAGS) -DFPKG_ALIAS_OUT=$(FPKG_BUILD) -c $< -o $@

$(FPKG_BUILD)/fpkg_alias_worker.bin: src/fpkg/fpkg_alias_worker.S src/fpkg/fpkg_bootstrap_layout.h | $(FPKG_BUILD)
	$(FPKG_A53_CC) --target=aarch64-none-elf -Isrc/fpkg -x assembler-with-cpp -c $< -o $(FPKG_BUILD)/fpkg_alias_worker.o
	$(FPKG_A53_LD) --target=aarch64-none-elf -Wl,-e,fpkg_write_blob_start -Wl,-Ttext,0 -nostdlib -o $(FPKG_BUILD)/fpkg_alias_worker.elf $(FPKG_BUILD)/fpkg_alias_worker.o
	$(FPKG_A53_OBJCOPY) -O binary --only-section=.text $(FPKG_BUILD)/fpkg_alias_worker.elf $@
	@test $$(wc -c < $@) -eq 952

# ---------------------------------------------------------------------------
# Pinned crypto submodules
# ---------------------------------------------------------------------------
MODULE   := module
BEARSSL  := $(MODULE)/BearSSL
ISA_L    := $(MODULE)/isa-l_crypto
BSD_HDRS := $(PS5_PAYLOAD_SDK)/target/include

GIT        ?= git

BEARSSL_SENTINEL := $(BEARSSL)/src/ssl/ssl_engine.c
ISAL_SENTINEL    := $(ISA_L)/include/isa-l_crypto/aes_xts.h

.PHONY: modules
modules:
	@set -e; \
	if [ ! -f "$(BEARSSL_SENTINEL)" ] || [ ! -f "$(ISAL_SENTINEL)" ]; then \
	  $(GIT) submodule update --init --recursive "$(BEARSSL)" "$(ISA_L)"; \
	fi; \
	test -f "$(BEARSSL_SENTINEL)" && test -f "$(ISAL_SENTINEL)"

BEARSSL_LIB := $(BEARSSL)/build/libbearssl.a
BEARSSL_CC  := $(HOSTCC) -nostdlib -nostdinc -isystem $(BSD_HDRS) -O3 -march=znver2 -g \
                -ffreestanding -fno-stack-protector -ffunction-sections -fdata-sections -fvisibility=hidden \
                -include "$(abspath $(MODULE)/overrides.h)"

$(BEARSSL_LIB): $(MODULE)/overrides.h | modules
	@test -f $(BEARSSL)/src/ssl/ssl_engine.c || \
	  { echo "module/BearSSL is not populated; run: make modules"; exit 1; }
	@mkdir -p $(BEARSSL)/build/obj
	@find "$(BEARSSL)/src" -type f -name '*.c' -exec sh -ec '\
	  for f do \
	    o="$(BEARSSL)/build/obj/$${f#$(BEARSSL)/src/}"; o="$${o%.c}.o"; \
	    mkdir -p "$$(dirname "$$o")"; \
	    if [ ! -f "$$o" ] || [ "$$f" -nt "$$o" ] || [ "$(MODULE)/overrides.h" -nt "$$o" ]; then \
	      $(BEARSSL_CC) -W -Wall -Os -fPIC -I"$(BEARSSL)/src" -I"$(BEARSSL)/inc" -c -o "$$o.tmp" "$$f" || { \
	        rm -f "$$o.tmp"; printf "bearssl: failed to compile %s\n" "$$f" >&2; exit 1; \
	      }; \
	      mv -f "$$o.tmp" "$$o"; \
	    fi; \
	  done' sh {} +
	@echo "  bearssl: $$(find "$(BEARSSL)/build/obj" -name '*.o' | wc -l) objects total"
	@find "$(BEARSSL)/build/obj" -type f -name '*.o' -exec $(HOSTAR) crs "$@" {} +

ISAL_OBJDIR := $(ISA_L)/bin/ps5-zen2-minimal
ISAL_LIB    := $(ISA_L)/bin/isa-l_crypto.a
ISAL_CFLAGS := -O3 -fPIC -ffunction-sections -fdata-sections -fno-stack-protector \
               -U_FORTIFY_SOURCE -DNO_COMPAT_ISAL_CRYPTO_API_2_24 -DSAFE_PARAM \
               -I$(ISA_L)/include
ISAL_ASFLAGS := -f elf64 -D SAFE_DATA -I$(ISA_L)/ -I$(ISA_L)/include/ \
                -I$(ISA_L)/aes/ -I$(ISA_L)/sha256_mb/ -I$(ISA_L)/intel-ipsec-mb/lib/
ISAL_OBJS := $(ISAL_OBJDIR)/isa_l_crypto_ps5_minimal.o \
             $(ISAL_OBJDIR)/keyexp_128.o \
             $(ISAL_OBJDIR)/cbc_dec_128_x8_avx.o \
             $(ISAL_OBJDIR)/XTS_AES_128_enc_expanded_key_avx.o \
             $(ISAL_OBJDIR)/XTS_AES_128_dec_expanded_key_avx.o \
             $(ISAL_OBJDIR)/isa_l_crypto_ps5_sha256_zen2.o \
             $(ISAL_OBJDIR)/sha256_ni_x1.o

# These prerequisites may not exist when make first reads a fresh checkout.
$(ISA_L)/aes/keyexp_128.asm $(ISA_L)/aes/cbc_dec_128_x8_avx.asm \
$(ISA_L)/aes/XTS_AES_128_enc_expanded_key_avx.asm \
$(ISA_L)/aes/XTS_AES_128_dec_expanded_key_avx.asm \
$(ISA_L)/sha256_mb/sha256_ni_x1.asm: | modules
	@test -f "$@" || { echo "Missing submodule source: $@" >&2; exit 1; }

$(ISAL_OBJDIR):
	mkdir -p $@

$(ISAL_OBJDIR)/isa_l_crypto_ps5_minimal.o: $(MODULE)/isa_l_crypto_ps5_minimal.c | $(ISAL_OBJDIR) modules
	$(HOSTCC) $(ISAL_CFLAGS) -c $< -o $@
$(ISAL_OBJDIR)/isa_l_crypto_ps5_sha256_zen2.o: $(MODULE)/isa_l_crypto_ps5_sha256_zen2.asm | $(ISAL_OBJDIR)
	$(NASM) $(ISAL_ASFLAGS) $< -o $@
$(ISAL_OBJDIR)/keyexp_128.o: $(ISA_L)/aes/keyexp_128.asm | $(ISAL_OBJDIR) modules
	$(NASM) $(ISAL_ASFLAGS) $< -o $@
$(ISAL_OBJDIR)/cbc_dec_128_x8_avx.o: $(ISA_L)/aes/cbc_dec_128_x8_avx.asm | $(ISAL_OBJDIR) modules
	$(NASM) $(ISAL_ASFLAGS) $< -o $@
$(ISAL_OBJDIR)/XTS_AES_128_enc_expanded_key_avx.o: $(ISA_L)/aes/XTS_AES_128_enc_expanded_key_avx.asm | $(ISAL_OBJDIR) modules
	$(NASM) $(ISAL_ASFLAGS) $< -o $@
$(ISAL_OBJDIR)/XTS_AES_128_dec_expanded_key_avx.o: $(ISA_L)/aes/XTS_AES_128_dec_expanded_key_avx.asm | $(ISAL_OBJDIR) modules
	$(NASM) $(ISAL_ASFLAGS) $< -o $@
$(ISAL_OBJDIR)/sha256_ni_x1.o: $(ISA_L)/sha256_mb/sha256_ni_x1.asm | $(ISAL_OBJDIR) modules
	$(NASM) $(ISAL_ASFLAGS) $< -o $@

$(ISAL_LIB): $(ISAL_OBJS)
	$(HOSTAR) crs $@ $(ISAL_OBJS)
	$(HOSTSTRIP) -d -R .comment $@

src/uelf/crt.o: src/uelf/crt.asm
	$(YASM) src/uelf/crt.asm -f elf64 -o $@

src/uelf/uelf: $(wildcard src/uelf/*.c) $(wildcard src/uelf/*.h) \
               include/structs.h \
               include/fpkg-control.h include/fpkg-resume.h \
               include/fpkg-firmware-profile.h include/fpkg-firmware-policy.h \
               src/uelf/crt.o $(BEARSSL_LIB) $(ISAL_LIB) $(BUILD_CONFIG)
	$(HOSTCC) -Wl,-Bsymbolic -Wl,-gc-sections -ffunction-sections -fdata-sections \
	  $(UELF_OPT) $(UELF_ARCH) -g -Iinclude -iquote $(MODULE) -isystem $(BSD_HDRS) -isystem $(ISA_L)/include \
	  -nostdinc -nostdlib -mgeneral-regs-only -fno-stack-protector -fPIE -fPIC \
	  -shared -fvisibility=hidden -ffreestanding src/uelf/crt.o \
	  -DKSTUFF_OBS=$(KSTUFF_OBS) -DFPKG_ENABLE_FW_14_PLUS=$(FPKG_FW_14_PLUS) -DKSTUFF_KELF_NO_TF=$(KSTUFF_KELF_NO_TF) -DKSTUFF_FPKG_P2=$(KSTUFF_FPKG_P2) -DKSTUFF_FSELF_P3=$(KSTUFF_FSELF_P3) -DKSTUFF_FSELF_P3_DENY=$(KSTUFF_FSELF_P3_DENY) -DKSTUFF_FSELF_P3_NOXO=$(KSTUFF_FSELF_P3_NOXO) -DKSTUFF_KLOGK=$(KSTUFF_KLOGK) $(wildcard src/uelf/*.c) \
	  $(BEARSSL_LIB) $(ISAL_LIB) \
	  -o $@ -Wl,-z,max-page-size=4096
	@# UELF has no TLS, so a stack-protector read of %fs:0x28 faults and hangs the console; some distro compilers enable it by default.
	@if LC_ALL=C grep -q __stack_chk_fail $@; then \
	  echo "error: $@ uses the stack protector; run make clean and rebuild" >&2; rm -f $@; exit 1; \
	fi

src/uelf/uelf.bin: src/uelf/uelf
	$(HOSTOBJCOPY) --strip-all $< $@

src/core/end_shim.o: src/core/end_shim.S $(BUILD_CONFIG)
	$(CC) $(CPPFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(FREESTANDING) kstuff.elf
	find src build -name '*.d' -delete 2>/dev/null || true
	rm -f src/kelf src/kelf.o src/core/shellcore_hooks/fpkg_mount.bin src/core/shellcore_hooks/fpkg_resume.bin src/structs.inc
	rm -f src/uelf/uelf src/uelf/uelf.bin src/uelf/crt.o
	rm -f $(BUILD_CONFIG)
	rm -rf $(FPKG_BUILD)
	rm -rf $(ISAL_OBJDIR) $(ISAL_LIB)
	rm -rf $(BEARSSL)/build/obj $(BEARSSL_LIB)

.PHONY: all clean modules

-include $(OBJS:.o=.d)
