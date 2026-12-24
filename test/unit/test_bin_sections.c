// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

static bool load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	return true;
}

static ut64 baddr(RzBinFile *bf) {
	return 0;
}

static RzBinSection *section(const char *name, ut64 paddr, ut64 size, ut64 vaddr, ut64 vsize) {
	RzBinSection *s = rz_bin_section_new(name);
	s->paddr = paddr;
	s->size = size;
	s->vaddr = vaddr;
	s->vsize = vsize;
	return s;
}

static RzPVector *few_sections(RzBinFile *bf) {
	RzPVector *r = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	RzBinSection *segment = section("LOAD0", 0x0, 0x1000, 0x1000, 0x1000);
	segment->is_segment = true;
	rz_pvector_push(r, segment);
	rz_pvector_push(r, section("data", 0x200, 0x80, 0x1200, 0x100));
	rz_pvector_push(r, section("text", 0x100, 0x100, 0x1100, 0x100));
	rz_pvector_push(r, section("outer", 0x300, 0x100, 0x1300, 0x100));
	rz_pvector_push(r, section("inner", 0x340, 0x10, 0x1340, 0x10));
	rz_pvector_push(r, section("tbss", 0x500, 0x0, 0x1500, 0x20));
	rz_pvector_push(r, section("bss", 0x500, 0x0, 0x1500, 0x100));
	rz_pvector_push(r, section("wraps", UT64_MAX - 0xf, 0x20, UT64_MAX - 0xf, 0x20));
	return r;
}

// many small sections at pseudo-random places, a lot of them overlap
static RzPVector *many_sections(RzBinFile *bf) {
	RzPVector *r = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	ut32 x = 1;
	for (size_t i = 0; i < 300; i++) {
		ut32 v[4];
		for (size_t j = 0; j < RZ_ARRAY_SIZE(v); j++) {
			x = x * 1103515245 + 12345;
			v[j] = x >> 16;
		}
		RzBinSection *s = section("s", v[0] % 0x1000, v[1] % 0x40, v[2] % 0x1000, v[3] % 0x40);
		s->is_segment = !(i % 10);
		rz_pvector_push(r, s);
	}
	return r;
}

static RzBinFile *open_bin(RzBin *bin, RzBinPlugin *plugin, RzBuffer *buf, ut64 loadaddr) {
	rz_bin_plugin_add(bin, plugin);
	bin->filter_rules = RZ_BIN_REQ_SECTIONS;
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, loadaddr, false);
	opt.filename = "sections.bin";
	opt.pluginname = plugin->name;
	return rz_bin_open_buf(bin, buf, &opt);
}

#define assert_section(addr, va, expect) \
	do { \
		RzBinSection *s = rz_bin_get_section_at(o, addr, va); \
		mu_assert_notnull(s, "section at " #addr); \
		mu_assert_streq(s->name, expect, "section at " #addr); \
	} while (0)

bool test_section_at(void) {
	RzBinPlugin plugin = { .name = "test_sections", .load_buffer = load_buffer, .baddr = baddr, .sections = few_sections };
	RzBin *bin = rz_bin_new();
	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)"sections", 8);
	RzBinFile *bf = open_bin(bin, &plugin, buf, 0);
	mu_assert_notnull(bf, "open");
	RzBinObject *o = bf->o;

	assert_section(0x1100, true, "text");
	assert_section(0x11ff, true, "text");
	assert_section(0x1200, true, "data");
	assert_section(0x100, false, "text");
	assert_section(0x27f, false, "data");
	mu_assert_null(rz_bin_get_section_at(o, 0x280, false), "size is used for physical addresses");
	assert_section(0x1280, true, "data");
	mu_assert_null(rz_bin_get_section_at(o, 0x1000, true), "segments are ignored");
	mu_assert_null(rz_bin_get_section_at(o, 0x1400, true), "end is exclusive");

	// the first one wins if they overlap
	assert_section(0x1340, true, "outer");
	assert_section(0x340, false, "outer");
	assert_section(0x1500, true, "tbss");
	assert_section(0x1520, true, "bss");
	mu_assert_null(rz_bin_get_section_at(o, 0x500, false), "empty sections are ignored");
	mu_assert_null(rz_bin_get_section_at(o, UT64_MAX, true), "wrapping sections are ignored");
	mu_assert_null(rz_bin_get_section_at(o, 0, true), "wrapping sections are ignored");

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

bool test_section_at_rebased(void) {
	RzBinPlugin plugin = { .name = "test_sections", .load_buffer = load_buffer, .baddr = baddr, .sections = few_sections };
	RzBin *bin = rz_bin_new();
	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)"sections", 8);
	RzBinFile *bf = open_bin(bin, &plugin, buf, 0x4000);
	mu_assert_notnull(bf, "open");
	RzBinObject *o = bf->o;
	assert_section(0x4100, false, "text");
	mu_assert_null(rz_bin_get_section_at(o, 0x100, false), "loadaddr moves physical addresses");

	rz_bin_set_baddr(bin, 0x100000);
	assert_section(0x101100, true, "text");
	mu_assert_null(rz_bin_get_section_at(o, 0x1100, true), "not at the old address anymore");
	assert_section(0x4100, false, "text");

	rz_bin_set_baddr(bin, UT64_MAX);
	assert_section(0x1100, true, "text");

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

bool test_section_pushed_later(void) {
	RzBinPlugin plugin = { .name = "test_sections", .load_buffer = load_buffer, .baddr = baddr, .sections = few_sections };
	RzBin *bin = rz_bin_new();
	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)"sections", 8);
	RzBinFile *bf = open_bin(bin, &plugin, buf, 0);
	mu_assert_notnull(bf, "open");
	RzBinObject *o = bf->o;
	mu_assert_null(rz_bin_get_section_at(o, 0x8000, true), "nothing there yet");
	rz_pvector_push(o->sections, section(".rom", 0x1f0, 0x9000, 0x11f0, 0x9000));
	assert_section(0x8000, true, ".rom");
	assert_section(0x8000, false, ".rom");
	assert_section(0x11f8, true, "text");

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static RzBinSection *linear_search(RzBinObject *o, ut64 off, bool va) {
	void **it;
	rz_pvector_foreach (o->sections, it) {
		RzBinSection *s = *it;
		ut64 from = va ? rz_bin_object_addr_with_base(o, s->vaddr) : s->paddr;
		if (!s->is_segment && off >= from && off < from + (va ? s->vsize : s->size)) {
			return s;
		}
	}
	return NULL;
}

bool test_section_at_many(void) {
	RzBinPlugin plugin = { .name = "test_sections", .load_buffer = load_buffer, .baddr = baddr, .sections = many_sections };
	RzBin *bin = rz_bin_new();
	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)"sections", 8);
	RzBinFile *bf = open_bin(bin, &plugin, buf, 0);
	mu_assert_notnull(bf, "open");
	RzBinObject *o = bf->o;
	const ut64 bases[] = { 0, 0x10000 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bases); i++) {
		rz_bin_set_baddr(bin, bases[i]);
		for (ut64 a = 0; a < 0x1100; a++) {
			mu_assert_ptreq(rz_bin_get_section_at(o, a, false), linear_search(o, a, false), "physical");
			mu_assert_ptreq(rz_bin_get_section_at(o, bases[i] + a, true), linear_search(o, bases[i] + a, true), "virtual");
		}
	}
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_section_at);
	mu_run_test(test_section_at_rebased);
	mu_run_test(test_section_pushed_later);
	mu_run_test(test_section_at_many);
	return tests_passed != tests_run;
}

mu_main(all_tests)
