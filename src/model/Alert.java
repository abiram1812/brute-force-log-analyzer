
package model;

public record Alert(
    String attackType,
    String ip,
    Severity severity,
    int count,
    String description
) { }
