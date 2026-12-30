package weir;

import java.time.LocalTime;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.function.Consumer;

final class Log {
    private static final Deque<String> LINES = new ArrayDeque<>();
    static volatile Consumer<String> sink = System.out::println;
    static synchronized void add(String s) {
        String l = LocalTime.now().truncatedTo(ChronoUnit.SECONDS) + "  " + s;
        LINES.addLast(l);
        if (LINES.size() > 1000) LINES.removeFirst();
        sink.accept(l);
    }
    static synchronized String all() { return String.join("\n", LINES); }
}
