# CRYPTIX — Brute Force Log Analyzer

**CRYPTIX** is a Java-based log analysis application that identifies suspicious authentication activity, including brute-force attempts, password spraying, and possible account compromise.

> Every signal matters. Find the breach before it begins.

## Project overview

CRYPTIX reads authentication log entries, parses them into structured events, and analyzes the events using two implementations of the same `LogAnalyzer` interface:

- **Object-Oriented (OOP) analyzer** — uses a detector-based design. `AnalyzerEngine` coordinates individual detectors for brute force, password spray, and possible compromise.
- **Functional analyzer** — uses Java Streams, lambdas, predicates, grouping, and related functional operations to perform the detection.

Both implementations are intended to produce equivalent alerts for the same input.

## Detection rules

The current project rules are defined in `src/model/Rules.java`:

- **Brute force:** at least 5 failed logins from the same IP address within a 120-second window.
- **Password spray:** failed logins from the same IP address involving at least 5 distinct usernames.
- **Possible compromise:** a successful login from an IP address after at least 5 failures within the preceding 120 seconds.

Alert severity is assigned by the application rules. Check `Rules.java` and the detector implementations for the exact thresholds and behavior.

## Requirements

- Java Development Kit (JDK) 17 or later
- Windows PowerShell, Command Prompt, or another terminal
- Included JUnit Platform Console Standalone JAR for running tests

No external build tool is required for the commands below.

## Project structure

```text
brute-force-log-analyzer/
├── docs/
│   ├── screenshots/             # GUI evidence
│   ├── junit-test-results.png   # JUnit test evidence
│   └── uml-class-diagram.png    # UML class diagram
├── lib/
│   └── junit-platform-console-standalone-1.10.2.jar
├── src/
│   ├── functional/              # Functional analyzer
│   ├── gui/                     # Java Swing interface
│   ├── model/                   # Models, interface, rules and enums
│   ├── oo/                      # Object-oriented detectors and engine
│   ├── parser/                  # Log parsing
│   └── util/                    # Benchmark and log generator
└── test/
    └── AnalyzerTest.java        # JUnit tests
```

## Compile the application

Run these commands from the project root.

### PowerShell

```powershell
New-Item -ItemType Directory -Force out
javac -d out src\model\*.java src\parser\*.java src\oo\*.java src\functional\*.java src\util\*.java src\gui\*.java
```

## Run the GUI

```powershell
java -cp out gui.MainWindow
```

The Swing interface supports the project workflows implemented in the GUI, including loading log data, selecting an analyzer, viewing/filtering analysis results, and exporting results to CSV.

## Run the JUnit tests

Compile the application classes and test class:

```powershell
javac -cp "lib\junit-platform-console-standalone-1.10.2.jar" -d out src\model\*.java src\parser\*.java src\oo\*.java src\functional\*.java src\util\*.java test\AnalyzerTest.java
```

Execute the test suite:

```powershell
java -jar lib\junit-platform-console-standalone-1.10.2.jar execute --class-path out --select-class AnalyzerTest
```

The project test suite covers normal traffic, threshold behavior, time-window boundaries, brute-force detection, password spraying, possible compromise, malformed input, multiple source IPs, generated logs, and agreement between the two analyzers.

## Run the benchmark

After compiling the project:

```powershell
java -cp out util.Benchmark
```

The benchmark compares the OOP and Functional analyzers on generated log data. Runtime measurements depend on the machine, JVM, and execution conditions; use them as observations from a particular run rather than universal performance claims.

## Log format

The parser expects entries in this format:

```text
yyyy-MM-dd HH:mm:ss EVENT user=username ip=address
```

Supported event types include:

- `FAILED_LOGIN`
- `SUCCESS_LOGIN`

Malformed or unsupported lines are skipped by the parser.

## Main components

| Component | Responsibility |
|---|---|
| `LogParser` | Parses raw log lines into structured log entries |
| `LogAnalyzer` | Common interface for analyzer implementations |
| `AnalyzerEngine` | Coordinates the object-oriented detector collection |
| `BruteForceDetector` | Detects repeated failed logins |
| `SprayDetector` | Detects failures across multiple usernames |
| `CompromiseDetector` | Detects a success following repeated failures |
| `FunctionalAnalyzer` | Implements the detection logic using functional constructs |
| `MainWindow` | Provides the Java Swing graphical interface |
| `AnalyzerTest` | Verifies detection and analyzer behavior |

## Evidence

The `docs/` directory contains the UML class diagram, JUnit test evidence, and screenshots of the graphical interface.

## Notes

- Run commands from the project root directory.
- The `out/` directory is generated during compilation and is not required in the source submission.
- The included JUnit JAR is used only for testing.
- For exact detection thresholds and implementation details, refer to the source files in `src/`.
