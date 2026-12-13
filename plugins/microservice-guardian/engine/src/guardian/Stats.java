package guardian;

import java.io.PrintStream;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryType;

/** --stats: wall time, JVM uptime (includes start-up), peak heap and output size, on stderr so stdout stays parseable. */
final class Stats {
    private Stats() {}

    static void print(String cmd, long millis, String full, String shown, PrintStream err) {
        long peak = 0;
        for (MemoryPoolMXBean p : ManagementFactory.getMemoryPoolMXBeans()) if (p.getType() == MemoryType.HEAP && p.getPeakUsage() != null) peak += p.getPeakUsage().getUsed();
        long uptime = ManagementFactory.getRuntimeMXBean().getUptime();
        err.println("stats: command=" + cmd + " work=" + millis + "ms jvm-uptime=" + uptime + "ms peak-heap=" + (peak / (1024 * 1024)) + "MiB output=" + full.length()
                + " chars (~" + Budget.estimate(full) + " tokens)" + (shown.length() != full.length() ? " shown=" + shown.length() + " chars (~" + Budget.estimate(shown) + " tokens)" : "")
                + "; tokens are estimated as characters/4");
    }
}
