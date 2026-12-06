# CRYPTIX — Brute Force Log Analyzer

> **Every signal matters. Find the breach before it begins.**

CRYPTIX is a Java-based authentication log analysis application that identifies suspicious activity, including brute-force attempts, password spraying, and possible account compromise.

![Java](https://img.shields.io/badge/Java-17%2B-orange)
![Interface](https://img.shields.io/badge/GUI-Java%20Swing-blue)
![Tests](https://img.shields.io/badge/Tests-JUnit%205-25A162)

## Overview

CRYPTIX parses authentication log entries into structured events and analyzes them through two implementations of a shared `LogAnalyzer` interface:

- **Object-Oriented (OOP):** `AnalyzerEngine` coordinates separate detector classes. This design makes detection responsibilities modular and supports adding detectors.
- **Functional:** `FunctionalAnalyzer` uses Java Streams, lambdas, predicates, grouping and related functional constructs.

Both analyzers are designed to produce equivalent alerts for the same input. The project includes a Java Swing interface, CSV export, JUnit tests and a benchmark utility.

## Application preview

The following screenshots show the CRYPTIX desktop interface.

| Interface screenshot | Interface screenshot |
|---|---|
| ![CRYPTIX GUI screenshot 1](docs/screenshots/gui-1.png) | ![CRYPTIX GUI screenshot 2](docs/screenshots/gui-2.png) |
| ![CRYPTIX GUI screenshot 3](docs/screenshots/gui-3.png) | ![CRYPTIX GUI screenshot 4](docs/screenshots/gui-4.png) |

![CRYPTIX GUI screenshot 5](docs/screenshots/gui-5.png)

## Detection rules

The current thresholds are defined in `src/model/Rules.java`:

| Detection | Rule |
|---|---|
| Brute force | At least 5 failed logins from the same IP address within a 120-second window |
| Password spray | Failed logins from the same IP address involving at least 5 distinct usernames |
| Possible compromise | A successful login from an IP address after at least 5 failures within the preceding 120 seconds |

Alert severity is assigned by the application rules. Refer to `Rules.java` and the detector implementations for the exact severity thresholds and behavior.

## Architecture

The application is organised into separate packages for parsing, shared models, analysis strategies, the GUI and utilities.

![CRYPTIX UML class diagram](docs/uml-class-diagram.png)

### Main components

| Component | Responsibility |
|---|---|
| `LogParser` | Parses raw log lines into structured log entries |
| `LogAnalyzer` | Common interface for analyzer implementations |
| `AnalyzerEngine` | Coordinates the object-oriented detector collection |
| `BruteForceDetector` | Detects repeated failed logins |
| `SprayDetector` | Detects failures across multiple usernames |
| `CompromiseDetector` | Detects a success following repeated failures |
| `FunctionalAnalyzer` | Implements detection logic using functional constructs |
| `MainWindow` | Provides the Java Swing graphical interface |
| `AnalyzerTest` | Verifies detection and analyzer behavior |

## Technology stack

- **Language:** Java 17 or later
- **GUI:** Java Swing
- **Testing:** JUnit 5 (JUnit Platform Console Standalone)
- **Version control:** Git and GitHub
- **Core concepts:** Object-Oriented Programming, Functional Programming, Java Streams, event-driven GUI programming

## Getting started

### Requirements

- JDK 17 or later
- Windows PowerShell, Command Prompt, or another terminal
- The included JUnit JAR (only required to run tests)

No external build tool is required for the commands below. Run all commands from the project root.

### 1. Compile

**PowerShell:**

```powershell
New-Item -ItemType Directory -Force out
javac -d out src\model\*.java src\parser\*.java src\oo\*.java src\functional\*.java src\util\*.java src\gui\*.java
```

### 2. Launch the GUI

```powershell
java -cp out gui.MainWindow
```

The interface supports the implemented workflows for loading log data, selecting an analyzer, viewing and filtering analysis results, and exporting results to CSV.

### 3. Run the JUnit tests

Compile the application classes and test class:

```powershell
javac -cp "lib\junit-platform-console-standalone-1.10.2.jar" -d out src\model\*.java src\parser\*.java src\oo\*.java src\functional\*.java src\util\*.java test\AnalyzerTest.java
```

Execute the test suite:

```powershell
java -jar lib\junit-platform-console-standalone-1.10.2.jar execute --class-path out --select-class AnalyzerTest
```

The tests cover normal traffic, threshold behavior, time-window boundaries, brute-force detection, password spraying, possible compromise, malformed input, multiple source IPs, generated logs and agreement between the two analyzers.

Test evidence is available in [docs/junit-test-results.png](docs/junit-test-results.png).

### 4. Run the benchmark

After compiling:

```powershell
java -cp out util.Benchmark
```

The benchmark compares the OOP and Functional analyzers on generated log data. Runtime measurements depend on the machine, JVM and execution conditions; treat them as observations from a particular run, not universal performance claims.

## Log format

The parser expects entries in this format:

```text
yyyy-MM-dd HH:mm:ss EVENT user=username ip=address
```

Supported event types include:

- `FAILED_LOGIN`
- `SUCCESS_LOGIN`

Malformed or unsupported lines are skipped by the parser.

## Project structure

```text
brute-force-log-analyzer/
├── docs/
│   ├── screenshots/             # GUI screenshots
│   ├── junit-test-results.png    # JUnit test evidence
│   └── uml-class-diagram.png     # UML class diagram
├── lib/
│   └── junit-platform-console-standalone-1.10.2.jar
├── src/
│   ├── functional/               # Functional analyzer
│   ├── gui/                      # Java Swing interface
│   ├── model/                    # Models, interface, rules and enums
│   ├── oo/                       # OOP detectors and engine
│   ├── parser/                   # Log parsing
│   └── util/                     # Benchmark and log generator
└── test/
    └── AnalyzerTest.java         # JUnit tests
```

## Notes

- Run commands from the project root directory.
- The `out/` directory is generated during compilation and is not required in the source submission.
- The included JUnit JAR is used for testing.
- Use synthetic or appropriately anonymised authentication logs when demonstrating the application. Do not publish real users' credentials or sensitive log data.
- For exact detection thresholds and implementation details, refer to the source files in `src/`.
