package com.rootcve.cve98260;

/**
 * Process-wide state for the one long-running job the UI is allowed to own.
 *
 * <p>The Activity is recreated often (API 37, edge-to-edge and configuration
 * changes).  A per-Activity boolean used to be the only guard, so a recreated
 * Activity could start a second run.sh while the first one was still alive and
 * the buttons stayed disabled forever.  This object is the single source of
 * truth instead: it is created before a job starts and cleared only by the
 * job thread's finally block.</p>
 */
final class JobState {
    enum Kind {
        RUN, DEPLOY, CLEAN
    }

    private static final Object LOCK = new Object();
    private static JobState current;

    final Kind kind;
    private volatile boolean active = true;

    private JobState(Kind kind) {
        this.kind = kind;
    }

    /** Atomically claims the job slot; null when another job is running. */
    static JobState tryStart(Kind kind) {
        synchronized (LOCK) {
            if (current != null && current.active)
                return null;
            JobState state = new JobState(kind);
            current = state;
            return state;
        }
    }

    /** Returns the active job, or null when no job is running. */
    static JobState current() {
        synchronized (LOCK) {
            return current != null && current.active ? current : null;
        }
    }

    static boolean isActive() {
        return current() != null;
    }

    /** Clears the slot.  Safe to call more than once. */
    void finish() {
        synchronized (LOCK) {
            active = false;
            if (current == this)
                current = null;
        }
    }

    String describe() {
        switch (kind) {
            case RUN:
                return "提权";
            case DEPLOY:
                return "部署资产";
            case CLEAN:
                return "清理";
            default:
                return kind.name();
        }
    }
}
