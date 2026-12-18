/* 9.458: bionic 没有 SysV 消息队列（msgget/msgsnd/msgctl），
   而引擎只在诊断命令 msgprobe 里用它们，因此给出返回 ENOSYS 的桩，
   保证主链（chain2）能链接、且 msgprobe 会明确失败而不是崩。 */
#include <errno.h>

int msgget(int key, int flags) { (void)key; (void)flags; errno = ENOSYS; return -1; }
int msgsnd(int id, const void *p, unsigned long n, int flags) {
    (void)id; (void)p; (void)n; (void)flags; errno = ENOSYS; return -1;
}
int msgctl(int id, int cmd, void *buf) { (void)id; (void)cmd; (void)buf; errno = ENOSYS; return -1; }
