/*	$OpenBSD$	*/

/*
 * Copyright (c) Kirill A. Korinsky <kirill@korins.ky>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <sys/param.h>
#include <sys/dead64.h>

#include <uvm/uvm_extern.h>

#include <machine/pmap.h>

void
dead64_mark(void *addr, size_t len)
{
	if (len != 0)
		__asm volatile(".byte 0x0f, 0x3f"
		    : : "D" (addr), "c" (len) : "memory");
}

void
dead64_mark_page(struct vm_page *pg)
{
	dead64_mark((void *)pmap_map_direct(pg), PAGE_SIZE);
}

void
dead64_save_page(struct vm_page *pg, void *buf)
{
	void *src = (void *)pmap_map_direct(pg);

	__asm volatile(".byte 0x0f, 0x3c"
	    : : "D" (buf), "S" (src), "c" ((size_t)PAGE_SIZE) : "memory");
}

void
dead64_restore_page(struct vm_page *pg, const void *buf)
{
	void *dst = (void *)pmap_map_direct(pg);

	__asm volatile(".byte 0x0f, 0x3b"
	    : : "D" (dst), "S" (buf), "c" ((size_t)PAGE_SIZE) : "memory");
}
