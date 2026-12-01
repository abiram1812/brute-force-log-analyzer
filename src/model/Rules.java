
package model;

import java.util.Comparator;

public final class Rules {

    private Rules() { }

    // Existing detection thresholds
    public static final int FAILURE_THRESHOLD = 5;
    public static final int WINDOW_SECONDS = 120;
    public static final int SPRAY_USERS = 5;

    // New experimental detection threshold
    public static final int ROOT_THRESHOLD = 3;

    // Sort alerts by IP and attack type
    public static final Comparator<Alert> ALERT_ORDER =
            Comparator.comparing(Alert::ip)
                    .thenComparing(Alert::attackType);

    // Brute force alert
    public static Alert bruteForce(String ip, int failures) {
        Severity s = failures >= 10
                ? Severity.HIGH
                : Severity.MEDIUM;

        return new Alert(
                "BRUTE_FORCE",
                ip,
                s,
                failures,
                failures + " failed logins, including "
                        + FAILURE_THRESHOLD + "+ within "
                        + WINDOW_SECONDS + "s"
        );
    }

    // Password spraying alert
    public static Alert spray(String ip, int users) {
        Severity s = users >= 10
                ? Severity.HIGH
                : Severity.MEDIUM;

        return new Alert(
                "PASSWORD_SPRAY",
                ip,
                s,
                users,
                "failed logins on " + users
                        + " different usernames"
        );
    }

    // Possible compromise alert
    public static Alert compromise(String ip, int failuresBefore) {
        return new Alert(
                "POSSIBLE_COMPROMISE",
                ip,
                Severity.HIGH,
                failuresBefore,
                "successful login right after "
                        + failuresBefore + " failures"
        );
    }

    // New experimental ROOT_TARGETED alert
    public static Alert rootTargeted(String ip, int count) {
        return new Alert(
                "ROOT_TARGETED",
                ip,
                Severity.MEDIUM,
                count,
                count + " failed login attempts targeting root"
        );
    }
}