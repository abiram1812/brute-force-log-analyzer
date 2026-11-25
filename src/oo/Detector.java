package oo;

import model.Alert;
import model.LogEntry;

import java.util.List;

/**
 * One detection rule.
 * Add a new attack type by adding a new class.
 */
public interface Detector {

    List<Alert> detect(List<LogEntry> entries);

}
