package util;

import functional.FunctionalAnalyzer;
import model.*;
import oo.AnalyzerEngine;
import parser.LogParser;

import java.util.List;

public class Benchmark {

    private static final int RUNS = 5;

    public static void main(String[] args) {

        List<LogEntry> logs =
                LogParser.parseLines(LogGenerator.generate(100_000, 42));

        System.out.println("Log entries: " + logs.size());

        LogAnalyzer oo = AnalyzerEngine.withDefaults();
        LogAnalyzer fn = new FunctionalAnalyzer();

        // Warm-up runs
        oo.analyze(logs);
        fn.analyze(logs);

        System.out.printf(
                "%-16s %8.1f ms (average of %d runs)%n",
                oo.name(), time(oo, logs), RUNS
        );

        System.out.printf(
                "%-16s %8.1f ms (average of %d runs)%n",
                fn.name(), time(fn, logs), RUNS
        );

        System.out.println(
                "Same alerts from both? "
                + oo.analyze(logs).equals(fn.analyze(logs))
        );
    }

    private static double time(
            LogAnalyzer analyzer,
            List<LogEntry> logs
    ) {
        long total = 0;

        for (int i = 0; i < RUNS; i++) {
            long start = System.nanoTime();

            analyzer.analyze(logs);

            total += System.nanoTime() - start;
        }

        return total / (double) RUNS / 1_000_000.0;
    }
}