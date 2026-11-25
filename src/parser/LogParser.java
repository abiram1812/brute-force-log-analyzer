package parser;

import model.EventType;
import model.LogEntry;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

public final class LogParser {

    private static final DateTimeFormatter FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private LogParser() {
        // Prevent object creation
    }

    public static Optional<LogEntry> parseLine(String line) {

        try {
            String[] parts = line.trim().split("\\s+");

            if (parts.length != 5) {
                return Optional.empty();
            }

            LocalDateTime timestamp = LocalDateTime.parse(
                    parts[0] + " " + parts[1],
                    FORMATTER
            );

            EventType type = EventType.valueOf(parts[2]);

            if (!parts[3].startsWith("user=")
                    || !parts[4].startsWith("ip=")) {
                return Optional.empty();
            }

            String user = parts[3].substring(5);
            String ip = parts[4].substring(3);

            if (user.isBlank() || ip.isBlank()) {
                return Optional.empty();
            }

            return Optional.of(
                    new LogEntry(timestamp, type, user, ip)
            );

        } catch (IllegalArgumentException
                 | DateTimeParseException exception) {
            return Optional.empty();
        }
    }

    public static List<LogEntry> parseLines(List<String> lines) {

        return lines.stream()
                .map(LogParser::parseLine)
                .flatMap(Optional::stream)
                .sorted(Comparator.comparing(LogEntry::timestamp))
                .toList();
    }

    public static List<LogEntry> parseFile(Path path)
            throws IOException {

        try (Stream<String> lines = Files.lines(path)) {
            return parseLines(lines.toList());
        }
    }
}
