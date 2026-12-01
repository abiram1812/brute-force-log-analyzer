
package oo;

import model.*;

import java.util.ArrayList;
import java.util.List;

public class AnalyzerEngine implements LogAnalyzer {

    private final List<Detector> detectors = new ArrayList<>();

    public AnalyzerEngine addDetector(Detector d) {
        detectors.add(d);
        return this;
    }

    public static AnalyzerEngine withDefaults() {
        return new AnalyzerEngine()
                .addDetector(new BruteForceDetector())
                .addDetector(new SprayDetector())
                .addDetector(new CompromiseDetector())
                .addDetector(new RootTargetedDetector());
    }

    @Override
    public List<Alert> analyze(List<LogEntry> entries) {
        List<Alert> all = new ArrayList<>();

        for (Detector d : detectors) {
            all.addAll(d.detect(entries));
        }

        all.sort(Rules.ALERT_ORDER);
        return all;
    }

    @Override
    public String name() {
        return "Object-Oriented";
    }
}