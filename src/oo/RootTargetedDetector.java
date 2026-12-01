
package oo;

import model.Alert;
import model.EventType;
import model.LogEntry;
import model.Rules;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

public class RootTargetedDetector implements Detector {

    @Override
    public List<Alert> detect(List<LogEntry> entries) {

        Map<String, Long> rootFailures = entries.stream()
                .filter(e -> e.type() == EventType.FAILED_LOGIN)
                .filter(e -> e.user().equalsIgnoreCase("root"))
                .collect(Collectors.groupingBy(
                        LogEntry::ip,
                        TreeMap::new,
                        Collectors.counting()
                ));

        return rootFailures.entrySet().stream()
                .filter(e -> e.getValue() >= Rules.ROOT_THRESHOLD)
                .map(e -> Rules.rootTargeted(
                        e.getKey(),
                        e.getValue().intValue()
                ))
                .toList();
    }
}