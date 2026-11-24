package model;

import java.time.LocalDateTime;

public record LogEntry(
    LocalDateTime timestamp,
    EventType type,
    String user,
    String ip
) { }
