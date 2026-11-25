package oo;

import model.*;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;

 /**
  * Flags an IP with FAILURE_THRESHOLD failures
  * inside WINDOW_SECONDS.
  */
public class BruteForceDetector implements Detector {

    @Override
    public List<Alert> detect(List<LogEntry> entries) {

        // Collect failed login times for each IP.
        Map<String, List<LocalDateTime>> failuresByIp =
                new TreeMap<>();

        for (LogEntry e : entries) {

            if (e.type() == EventType.FAILED_LOGIN) {

                failuresByIp.computeIfAbsent(
                        e.ip(), k -> new ArrayList<>()
                ).add(e.timestamp());
            }
        }

        List<Alert> alerts = new ArrayList<>();

        // Check each IP for a burst of failed logins.
        for (Map.Entry<String, List<LocalDateTime>> entry
                : failuresByIp.entrySet()) {

            List<LocalDateTime> times = entry.getValue();

            Collections.sort(times);

            boolean burst = false;

            for (int i = 0;
                 i + Rules.FAILURE_THRESHOLD - 1 < times.size();
                 i++) {

                LocalDateTime first = times.get(i);

                LocalDateTime last =
                        times.get(i + Rules.FAILURE_THRESHOLD - 1);

                if (Duration.between(first, last).getSeconds()
                        <= Rules.WINDOW_SECONDS) {

                    burst = true;
                    break;
                }
            }

            if (burst) {

                alerts.add(
                        Rules.bruteForce(entry.getKey(), times.size())
                );
            }
        }

        return alerts;
    }
}