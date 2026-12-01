
package functional;

import model.*;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

public class FunctionalAnalyzer implements LogAnalyzer {

    private static final Predicate<LogEntry> IS_FAILED =
            e -> e.type() == EventType.FAILED_LOGIN;

    @Override
    public List<Alert> analyze(List<LogEntry> entries) {
        return Stream.of(
                    bruteForce(entries),
                    spray(entries),
                    compromise(entries),
                    rootTargeted(entries)
                )
                .flatMap(List::stream)
                .sorted(Rules.ALERT_ORDER)
                .toList();
    }

    @Override
    public String name() {
        return "Functional";
    }

    static List<Alert> bruteForce(List<LogEntry> entries) {
        return entries.stream()
                .filter(IS_FAILED)
                .collect(Collectors.groupingBy(
                        LogEntry::ip,
                        TreeMap::new,
                        Collectors.mapping(
                                LogEntry::timestamp,
                                Collectors.toList()
                        )
                ))
                .entrySet().stream()
                .filter(en -> hasBurst(en.getValue()))
                .map(en -> Rules.bruteForce(
                        en.getKey(),
                        en.getValue().size()
                ))
                .toList();
    }

    static boolean hasBurst(List<LocalDateTime> times) {
        List<LocalDateTime> sorted =
                times.stream().sorted().toList();

        int windows = Math.max(
                0,
                sorted.size() - Rules.FAILURE_THRESHOLD + 1
        );

        return IntStream.range(0, windows)
                .anyMatch(i ->
                        Duration.between(
                                sorted.get(i),
                                sorted.get(i + Rules.FAILURE_THRESHOLD - 1)
                        ).getSeconds() <= Rules.WINDOW_SECONDS
                );
    }

    static List<Alert> spray(List<LogEntry> entries) {
        return entries.stream()
                .filter(IS_FAILED)
                .collect(Collectors.groupingBy(
                        LogEntry::ip,
                        TreeMap::new,
                        Collectors.mapping(
                                LogEntry::user,
                                Collectors.toSet()
                        )
                ))
                .entrySet().stream()
                .filter(en -> en.getValue().size() >= Rules.SPRAY_USERS)
                .map(en -> Rules.spray(
                        en.getKey(),
                        en.getValue().size()
                ))
                .toList();
    }

    static List<Alert> compromise(List<LogEntry> entries) {
        return entries.stream()
                .collect(Collectors.groupingBy(
                        LogEntry::ip,
                        TreeMap::new,
                        Collectors.toList()
                ))
                .entrySet().stream()
                .map(en -> firstCompromise(en.getValue())
                        .map(n -> Rules.compromise(en.getKey(), n)))
                .flatMap(Optional::stream)
                .toList();
    }

    static Optional<Integer> firstCompromise(List<LogEntry> events) {
        List<LogEntry> sorted = events.stream()
                .sorted(Comparator.comparing(LogEntry::timestamp))
                .toList();

        return sorted.stream()
                .filter(s -> s.type() == EventType.SUCCESS_LOGIN)
                .map(s -> (int) sorted.stream()
                        .filter(IS_FAILED)
                        .filter(f -> !f.timestamp().isAfter(s.timestamp()))
                        .filter(f -> !f.timestamp().isBefore(
                                s.timestamp().minusSeconds(
                                        Rules.WINDOW_SECONDS
                                )
                        ))
                        .count()
                )
                .filter(n -> n >= Rules.FAILURE_THRESHOLD)
                .findFirst();
    }

    static List<Alert> rootTargeted(List<LogEntry> entries) {
        return entries.stream()
                .filter(IS_FAILED)
                .filter(e -> e.user().equalsIgnoreCase("root"))
                .collect(Collectors.groupingBy(
                        LogEntry::ip,
                        TreeMap::new,
                        Collectors.counting()
                ))
                .entrySet().stream()
                .filter(e -> e.getValue() >= Rules.ROOT_THRESHOLD)
                .map(e -> Rules.rootTargeted(
                        e.getKey(),
                        e.getValue().intValue()
                ))
                .toList();
    }
}