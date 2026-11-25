package oo;

import model.*;

import java.util.*;

/**
 * Flags an IP whose failed logins touch
 * SPRAY_USERS different usernames.
 */
public class SprayDetector implements Detector {

    @Override
    public List<Alert> detect(List<LogEntry> entries) {

        Map<String, Set<String>> usersByIp = new TreeMap<>();

        for (LogEntry e : entries) {

            if (e.type() == EventType.FAILED_LOGIN) {

                usersByIp.computeIfAbsent(
                        e.ip(), k -> new TreeSet<>()
                ).add(e.user());
            }
        }

        List<Alert> alerts = new ArrayList<>();

        for (Map.Entry<String, Set<String>> entry
                : usersByIp.entrySet()) {

            if (entry.getValue().size() >= Rules.SPRAY_USERS) {

                alerts.add(
                        Rules.spray(
                                entry.getKey(),
                                entry.getValue().size()
                        )
                );
            }
        }

        return alerts;
    }
}