
import functional.FunctionalAnalyzer;
import model.*;
import oo.AnalyzerEngine;
import org.junit.jupiter.api.Test;
import parser.LogParser;
import util.LogGenerator;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AnalyzerTest {

    private final List<LogAnalyzer> analyzers =
            List.of(AnalyzerEngine.withDefaults(), new FunctionalAnalyzer());

    // Helper methods to create log lines
    private static String fail(String time, String user, String ip) {
        return "2026-10-13 " + time
                + " FAILED_LOGIN user=" + user + " ip=" + ip;
    }

    private static String ok(String time, String user, String ip) {
        return "2026-10-13 " + time
                + " SUCCESS_LOGIN user=" + user + " ip=" + ip;
    }

    private static List<LogEntry> logs(String... lines) {
        return LogParser.parseLines(Arrays.asList(lines));
    }

    // Runs BOTH analyzers and checks their alert types
    private void expectTypes(List<LogEntry> logs, String... expected) {
        for (LogAnalyzer a : analyzers) {
            List<String> types = a.analyze(logs).stream()
                    .map(Alert::attackType)
                    .toList();

            assertEquals(Arrays.asList(expected), types, a.name());
        }
    }

    @Test // T1
    void normalTrafficGivesNoAlerts() {
        expectTypes(logs(
                ok("09:00:00", "a", "10.0.0.1"),
                ok("09:05:00", "b", "10.0.0.2"),
                fail("09:10:00", "a", "10.0.0.1")
        ));
    }

    @Test // T2
    void fourFailuresIsNotEnough() {
        expectTypes(logs(
                fail("10:00:00", "a", "1.1.1.1"),
                fail("10:00:10", "a", "1.1.1.1"),
                fail("10:00:20", "a", "1.1.1.1"),
                fail("10:00:30", "a", "1.1.1.1")
        ));
    }

    @Test // T3
    void fiveFastFailuresIsBruteForce() {
        expectTypes(logs(
                fail("10:00:00", "a", "1.1.1.1"),
                fail("10:00:10", "a", "1.1.1.1"),
                fail("10:00:20", "a", "1.1.1.1"),
                fail("10:00:30", "a", "1.1.1.1"),
                fail("10:00:40", "a", "1.1.1.1")
        ), "BRUTE_FORCE");
    }

    @Test // T4
    void slowFailuresOutsideWindowAreIgnored() {
        expectTypes(logs(
                fail("10:00:00", "a", "1.1.1.1"),
                fail("10:05:00", "a", "1.1.1.1"),
                fail("10:10:00", "a", "1.1.1.1"),
                fail("10:15:00", "a", "1.1.1.1"),
                fail("10:20:00", "a", "1.1.1.1")
        ));
    }

    @Test // T5
    void fiveUsernamesFromOneIpIsPasswordSpray() {
        expectTypes(logs(
                fail("10:00:00", "admin", "2.2.2.2"),
                fail("10:10:00", "root", "2.2.2.2"),
                fail("10:20:00", "guest", "2.2.2.2"),
                fail("10:30:00", "test", "2.2.2.2"),
                fail("10:40:00", "user", "2.2.2.2")
        ), "PASSWORD_SPRAY");
    }

    @Test // T6
    void successAfterFailuresIsPossibleCompromise() {
        expectTypes(logs(
                fail("10:00:00", "a", "3.3.3.3"),
                fail("10:00:05", "a", "3.3.3.3"),
                fail("10:00:10", "a", "3.3.3.3"),
                fail("10:00:15", "a", "3.3.3.3"),
                fail("10:00:20", "a", "3.3.3.3"),
                ok("10:00:25", "a", "3.3.3.3")
        ), "BRUTE_FORCE", "POSSIBLE_COMPROMISE");
    }

    @Test // T7
    void twoAttackersGiveTwoAlerts() {
        expectTypes(logs(
                fail("10:00:00", "a", "4.4.4.4"),
                fail("10:00:01", "a", "4.4.4.4"),
                fail("10:00:02", "a", "4.4.4.4"),
                fail("10:00:03", "a", "4.4.4.4"),
                fail("10:00:04", "a", "4.4.4.4"),

                fail("10:00:00", "b", "5.5.5.5"),
                fail("10:00:01", "b", "5.5.5.5"),
                fail("10:00:02", "b", "5.5.5.5"),
                fail("10:00:03", "b", "5.5.5.5"),
                fail("10:00:04", "b", "5.5.5.5")
        ), "BRUTE_FORCE", "BRUTE_FORCE");
    }

    @Test // T8
    void failuresFromDifferentIpsAreNotCombined() {
        expectTypes(logs(
                fail("10:00:00", "a", "6.6.6.6"),
                fail("10:00:10", "a", "6.6.6.6"),
                fail("10:00:20", "a", "6.6.6.6"),
                fail("10:00:30", "a", "7.7.7.7"),
                fail("10:00:40", "a", "7.7.7.7"),
                fail("10:00:50", "a", "7.7.7.7")
        ));
    }

    @Test // T9
    void badLinesAreSkippedByTheParser() {
        List<LogEntry> parsed = logs(
                "garbage",
                "",
                "2026-13-45 99:99:99 FAILED_LOGIN user=a ip=1.1.1.1",
                "2026-10-13 10:00:00 HACKED user=a ip=1.1.1.1",
                fail("10:00:00", "a", "1.1.1.1")
        );

        assertEquals(1, parsed.size());
    }

    @Test // T10
    void emptyLogGivesNoAlerts() {
        expectTypes(logs());
    }

    @Test // T11
    void windowEdgeIsInclusive() {

        // Exactly 120 seconds: alert expected
        expectTypes(logs(
                fail("10:00:00", "a", "8.8.8.8"),
                fail("10:00:30", "a", "8.8.8.8"),
                fail("10:01:00", "a", "8.8.8.8"),
                fail("10:01:30", "a", "8.8.8.8"),
                fail("10:02:00", "a", "8.8.8.8")
        ), "BRUTE_FORCE");

        // 121 seconds: no alert expected
        expectTypes(logs(
                fail("10:00:00", "a", "9.9.9.9"),
                fail("10:00:30", "a", "9.9.9.9"),
                fail("10:01:00", "a", "9.9.9.9"),
                fail("10:01:30", "a", "9.9.9.9"),
                fail("10:02:01", "a", "9.9.9.9")
        ));
    }

    @Test // T12
    void generatedLogFindsAllThreeKnownAttackers() {
        List<LogEntry> big =
                LogParser.parseLines(LogGenerator.generate(10_000, 7));

        expectTypes(big,
                "PASSWORD_SPRAY",
                "BRUTE_FORCE",
                "BRUTE_FORCE",
                "POSSIBLE_COMPROMISE"
        );
    }

    @Test // T13
    void bothAnalyzersGiveIdenticalAlerts() {
        List<LogEntry> big =
                LogParser.parseLines(LogGenerator.generate(20_000, 99));

        assertEquals(
                analyzers.get(0).analyze(big),
                analyzers.get(1).analyze(big)
        );
    }
}