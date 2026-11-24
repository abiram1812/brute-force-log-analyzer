package model;

import java.util.List;

public interface LogAnalyzer {

    List<Alert> analyze(List<LogEntry> entries);

    String name();
}