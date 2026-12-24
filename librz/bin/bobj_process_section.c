// SPDX-FileCopyrightText: 2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only
#include <rz_bin.h>
#include "i/private.h"

static void process_handle_section(RzBinSection *section, RzBinObject *o, HtSP *filter_db) {
	// rebase physical address
	section->paddr += o->opts.loadaddr;

	if (!filter_db) {
		// we do not have to filter the names.
		return;
	}

	// check if section name was already found, then rename it.
	if (!ht_sp_find(filter_db, section->name, NULL)) {
		ht_sp_insert(filter_db, section->name, section);
		return;
	}

	char *name = rz_str_newf("%s_0x%" PFMT64x, section->name, section->paddr);
	free(section->name);
	section->name = name;
}

static void index_range(RzIntervalTree *tree, ut64 from, ut64 size, size_t idx) {
	ut64 to = from + size;
	if (to > from) { // otherwise it is empty or wraps around
		rz_interval_tree_insert(tree, from, to, (void *)idx);
	}
}

/**
 * \brief Make all sections which were added since the last call findable by address
 */
RZ_IPI void rz_bin_object_index_sections(RzBinObject *o) {
	for (; o->sections_indexed < rz_pvector_len(o->sections); o->sections_indexed++) {
		const RzBinSection *section = rz_pvector_at(o->sections, o->sections_indexed);
		if (section->is_segment) {
			continue;
		}
		index_range(&o->sections_by_paddr, section->paddr, section->size, o->sections_indexed);
		index_range(&o->sections_by_vaddr, section->vaddr, section->vsize, o->sections_indexed);
	}
}

RZ_IPI void rz_bin_set_and_process_sections(RzBinFile *bf, RzBinObject *o) {
	RzBin *bin = bf->rbin;
	RzBinPlugin *plugin = o->plugin;

	rz_interval_tree_fini(&o->sections_by_paddr);
	rz_interval_tree_fini(&o->sections_by_vaddr);
	rz_interval_tree_init(&o->sections_by_paddr, NULL);
	rz_interval_tree_init(&o->sections_by_vaddr, NULL);
	o->sections_indexed = 0;
	rz_pvector_free(o->sections);
	if (!plugin->sections || !(o->sections = plugin->sections(bf))) {
		o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}

	HtSP *filter_db = bin->filter ? ht_sp_new(HT_STR_DUP, NULL, NULL) : NULL;

	void **it;
	RzBinSection *element;
	rz_pvector_foreach (o->sections, it) {
		element = *it;
		process_handle_section(element, o, filter_db);
	}

	ht_sp_free(filter_db);
	rz_bin_object_index_sections(o);
}
