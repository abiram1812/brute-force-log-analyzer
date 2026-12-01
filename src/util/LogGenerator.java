
package util;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;

/** Creates a fake log: lots of normal traffic + 3 known attackers. */
public class LogGenerator {

    private static final DateTimeFormatter FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private static String line(
            LocalDateTime t, String type, String user, String ip) {
        return t.format(FORMAT) + " " + type
                + " user=" + user + " ip=" + ip;
    }

    /** The same seed always gives the same log. */
    public static List<String> generate(int normalCount, long seed) {
        Random r = new Random(seed);
        LocalDateTime day = LocalDateTime.of(2026, 10, 13, 0, 0, 0);
        List<String> lines = new ArrayList<>();

        // Normal traffic: 1000 office computers, each used by one employee.
        for (int i = 0; i < normalCount; i++) {
            int host = r.nextInt(1000);
            String ip = "192.168." + (host / 250)
                    + "." + (host % 250 + 1);

            String type = r.nextInt(100) < 3
                    ? "FAILED_LOGIN" : "SUCCESS_LOGIN";

            lines.add(line(
                    day.plusSeconds(r.nextInt(86400)),
                    type,
                    "emp" + host,
                    ip
            ));
        }

        // Attacker 1: 8 wrong passwords for admin, 3 seconds apart.
        LocalDateTime t1 = day.plusHours(10);

        for (int i = 0; i < 8; i++) {
            lines.add(line(
                    t1.plusSeconds(i * 3L),
                    "FAILED_LOGIN",
                    "admin",
                    "203.0.113.50"
            ));
        }

        // Attacker 2: 6 different usernames, 10 minutes apart.
        String[] names = {
                "admin", "root", "guest", "test", "user", "oracle"
        };

        for (int i = 0; i < names.length; i++) {
            lines.add(line(
                    day.plusHours(14).plusMinutes(i * 10L),
                    "FAILED_LOGIN",
                    names[i],
                    "198.51.100.7"
            ));
        }

        // Attacker 3: 6 failures, 5 seconds apart, then a success.
        LocalDateTime t3 = day.plusHours(20);

        for (int i = 0; i < 6; i++) {
            lines.add(line(
                    t3.plusSeconds(i * 5L),
                    "FAILED_LOGIN",
                    "alice",
                    "203.0.113.99"
            ));
        }

        lines.add(line(
                t3.plusSeconds(32),
                "SUCCESS_LOGIN",
                "alice",
                "203.0.113.99"
        ));

        // Real logs are not neatly grouped by time.
        Collections.shuffle(lines, r);

        return lines;
    }

    public static void writeToFile(List<String> lines, Path path)
            throws IOException {
        Files.write(path, lines);
    }
}
