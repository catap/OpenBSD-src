/* public domain */

#ifndef _SYS_DEAD64_H_
#define _SYS_DEAD64_H_

#include <sys/types.h>

struct vm_page;

void	dead64_mark(void *, size_t);
void	dead64_mark_page(struct vm_page *);
void	dead64_save_page(struct vm_page *, void *);
void	dead64_restore_page(struct vm_page *, const void *);

#endif
