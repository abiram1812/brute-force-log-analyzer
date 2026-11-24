
package model;

import java.util.Comparator;

public final class Rules {

    private Rules() { }

    public static final int FAILURE_THRESHOLD = 5;
    public static final int WINDOW_SECONDS = 120;
    public static final int SPRAY_USERS = 5;

    public static final Comparator<Alert> ALERT_ORDER =
            Comparator.comparing(Alert::ip)
                    .thenComparing(Alert::attackType);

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
                        + FAILURE_THRESHOLD
                        + "+ within "
                        + WINDOW_SECONDS + "s"
        );
    }

    public static Alert spray(String ip, int users) {
        Severity s = users >= 10
                ? Severity.HIGH
                : Severity.MEDIUM;

        return new Alert(
                "PASSWORD_SPRAY",
                ip,
                s,
                users,
                "failed logins on "
                        + users + " different usernames"
        );
    }

    public static Alert compromise(
            String ip,
            int failuresBefore) {

        return new Alert(
                "POSSIBLE_COMPROMISE",
                ip,
                Severity.HIGH,
                failuresBefore,
                "successful login right after "
                        + failuresBefore + " failures"
        );
    }
}
