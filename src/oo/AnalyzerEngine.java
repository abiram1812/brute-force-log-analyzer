package oo;

import model.*;

import java.util.ArrayList;
import java.util.List;

/**
 * The OO analyzer owns a list of Detector objects
 * and runs all detection rules.
 */
public class AnalyzerEngine implements LogAnalyzer {

    private final List<Detector> detectors = new ArrayList<>();

    // Add a detector to the engine.
    public AnalyzerEngine addDetector(Detector d) {
        detectors.add(d);
        return this;
    }

    // Create an engine with all three default detectors.
    public static AnalyzerEngine withDefaults() {

        return new AnalyzerEngine()
                .addDetector(new BruteForceDetector())
                .addDetector(new SprayDetector())
                .addDetector(new CompromiseDetector());
    }

    // Run every detector and combine their alerts.
    @Override
    public List<Alert> analyze(List<LogEntry> entries) {

        List<Alert> all = new ArrayList<>();

        for (Detector d : detectors) {
            all.addAll(d.detect(entries));
        }

        all.sort(Rules.ALERT_ORDER);

        return all;
    }

    // Return the analyzer's name.
    @Override
    public String name() {
        return "Object-Oriented";
    }
}