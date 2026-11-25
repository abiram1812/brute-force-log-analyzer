package oo;

import model.*;

import java.util.*;

/**
 * Flags a successful login that comes right after
 * repeated failed login attempts.
 */
public class CompromiseDetector implements Detector {

    @Override
    public List<Alert> detect(List<LogEntry> entries) {

        Map<String, List<LogEntry>> eventsByIp =
                new TreeMap<>();

        // Group all events by IP.
        for (LogEntry e : entries) {

            eventsByIp.computeIfAbsent(
                    e.ip(), k -> new ArrayList<>()
            ).add(e);
        }

        List<Alert> alerts = new ArrayList<>();

        for (Map.Entry<String, List<LogEntry>> entry
                : eventsByIp.entrySet()) {

            List<LogEntry> events = entry.getValue();

            events.sort(
                    Comparator.comparing(LogEntry::timestamp)
            );

            for (LogEntry success : events) {

                if (success.type() != EventType.SUCCESS_LOGIN) {
                    continue;
                }

                int failures = 0;

                for (LogEntry f : events) {

                    boolean isFailure =
                            f.type() == EventType.FAILED_LOGIN;

                    boolean notAfter =
                            !f.timestamp().isAfter(success.timestamp());

                    boolean inWindow =
                            !f.timestamp().isBefore(
                                    success.timestamp().minusSeconds(
                                            Rules.WINDOW_SECONDS
                                    )
                            );

                    if (isFailure && notAfter && inWindow) {
                        failures++;
                    }
                }

                if (failures >= Rules.FAILURE_THRESHOLD) {

                    alerts.add(
                            Rules.compromise(entry.getKey(), failures)
                    );

                    break;
                }
            }
        }

        return alerts;
    }
}