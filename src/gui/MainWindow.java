package gui;

import model.*;
import oo.AnalyzerEngine;
import functional.FunctionalAnalyzer;
import parser.LogParser;
import util.LogGenerator;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;
import javax.swing.plaf.basic.BasicComboBoxUI;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.geom.Ellipse2D;
import java.awt.geom.RoundRectangle2D;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

public class MainWindow extends JFrame {
    private static final Color BG = new Color(8, 6, 22);
    private static final Color PANEL = new Color(19, 14, 42);
    private static final Color PANEL_2 = new Color(31, 22, 66);
    private static final Color BORDER = new Color(91, 66, 145);
    private static final Color WHITE = new Color(247, 244, 255);
    private static final Color MUTED = new Color(166, 157, 195);
    private static final Color VIOLET = new Color(133, 83, 255);
    private static final Color MAGENTA = new Color(224, 74, 205);
    private static final Color CYAN = new Color(174, 145, 255);
    private static final Color RED = new Color(255, 91, 119);
    private static final Color AMBER = new Color(199, 169, 255);
    private static final Color GREEN = new Color(76, 220, 164);

    private List<LogEntry> entries = new ArrayList<>();
    private List<Alert> alerts = new ArrayList<>();
    private Path currentFile;
    private float animationPhase = 0f;
    private JScrollPane mainScrollPane;
    private int smoothScrollTarget = 0;
    private Timer smoothScrollTimer;

    private final JComboBox<String> analyzerBox =
            new JComboBox<>(new String[]{"Object-Oriented", "Functional"});
    private final JTextField filterField = new JTextField(17);
    private final JButton openButton = new GlowButton("＋  Import log file", VIOLET);
    private final JButton generateButton = new GlowButton("✦  Try demo data", new Color(164, 105, 255));
    private final JButton analyzeButton = new GlowButton("Run analysis", new Color(125, 92, 255));
    private final JButton exportButton = new GlowButton("Export CSV", new Color(185, 145, 255));
    private final JButton themeButton = new GlowButton("Light mode", new Color(180, 145, 255));
    private boolean darkMode = true;

    private final JLabel entriesValue = new JLabel("0");
    private final JLabel alertsValue = new JLabel("0");
    private final JLabel highValue = new JLabel("0");
    private final JLabel failuresValue = new JLabel("0");
    private final JLabel fileLabel = new JLabel("NO LOG FILE LOADED");
    private final JLabel statusLabel = new JLabel("SYSTEM READY");
    private final JLabel resultCount = new JLabel("0 alerts");

    private final DefaultTableModel tableModel = new DefaultTableModel(
            new String[]{"ATTACK TYPE", "IP ADDRESS", "SEVERITY", "COUNT", "DESCRIPTION"}, 0) {
        @Override public boolean isCellEditable(int row, int column) { return false; }
    };
    private final JTable alertTable = new JTable(tableModel);
    private final TableRowSorter<DefaultTableModel> sorter = new TableRowSorter<>(tableModel);

    public MainWindow() {
        setTitle("CRYPTIX — Brute Force Log Analyzer");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setMinimumSize(new Dimension(1100, 760));
        setSize(1500, 940);
        setLocationRelativeTo(null);
        getContentPane().setBackground(BG);
        setLayout(new BorderLayout());
        add(createSidebar(), BorderLayout.NORTH);
        add(createMainArea(), BorderLayout.CENTER);
        installWindowWideSmoothScrolling();
        configureTable();
        configureActions();
        updateButtons();

        // Subtle animated background motion, rendered on the Swing event thread.
        Timer animationTimer = new Timer(35, e -> {
            animationPhase += 0.012f;
            if (animationPhase > 1f) animationPhase = 0f;
            repaint();
        });
        animationTimer.start();
    }

    private JPanel createSidebar() {
        JPanel nav = new JPanel(new BorderLayout());
        nav.setBackground(new Color(15, 12, 34));
        nav.setBorder(new EmptyBorder(15, 30, 15, 30));
        JPanel brand = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 0));
        brand.setOpaque(false);
        JLabel emblem = label("C", 21, Font.BOLD, Color.WHITE);
        emblem.setHorizontalAlignment(SwingConstants.CENTER);
        emblem.setOpaque(true); emblem.setBackground(VIOLET);
        emblem.setPreferredSize(new Dimension(40, 40));
        JLabel name = label("CRYPTIX", 18, Font.BOLD, WHITE);
        JLabel sub = label("   /   SECURITY INTELLIGENCE", 10, Font.BOLD, CYAN);
        brand.add(emblem); brand.add(name); brand.add(sub);
        nav.add(brand, BorderLayout.WEST);
        nav.add(themeButton, BorderLayout.EAST);
        return nav;
    }

    private JLabel navItem(String text) {
        JLabel item = label(text, 12, Font.PLAIN, MUTED);
        item.setBorder(new EmptyBorder(14, 13, 14, 5));
        item.setAlignmentX(Component.LEFT_ALIGNMENT);
        return item;
    }

    private JScrollPane createMainArea() {
        JPanel page = new JPanel();
        page.setLayout(new BoxLayout(page, BoxLayout.Y_AXIS));
        page.setBackground(BG);
        page.setBorder(new EmptyBorder(18, 30, 24, 30));

        JPanel hero = createHero();
        hero.setPreferredSize(new Dimension(1200, 320));
        hero.setMaximumSize(new Dimension(Integer.MAX_VALUE, 320));
        hero.setAlignmentX(Component.LEFT_ALIGNMENT);
        page.add(hero);
        page.add(Box.createVerticalStrut(20));

        JPanel dashboard = createDashboard();
        dashboard.setAlignmentX(Component.LEFT_ALIGNMENT);
        dashboard.setMaximumSize(new Dimension(Integer.MAX_VALUE, 520));
        page.add(dashboard);
        page.add(Box.createVerticalStrut(30));
        page.add(createWorkflowSection());
        page.add(Box.createVerticalStrut(24));
        page.add(createFooter());

        JScrollPane scroll = new JScrollPane(page);
        mainScrollPane = scroll;
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.setBackground(BG);
        scroll.getViewport().setBackground(BG);
        scroll.getVerticalScrollBar().setUnitIncrement(24);
        scroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        return scroll;
    }

    private JPanel createWorkflowSection() {
        JPanel section = new JPanel(new BorderLayout(0, 16));
        section.setOpaque(false);
        section.setBorder(new EmptyBorder(8, 0, 8, 0));
        JPanel heading = new JPanel(new BorderLayout());
        heading.setOpaque(false);
        heading.add(label("Log ingestion workspace", 25, Font.BOLD, WHITE), BorderLayout.NORTH);
        heading.add(label("Bring in authentication logs, inspect the events, then investigate detected patterns.",
                13, Font.PLAIN, MUTED), BorderLayout.SOUTH);
        section.add(heading, BorderLayout.NORTH);

        JPanel cards = new JPanel(new GridLayout(1, 3, 16, 0));
        cards.setOpaque(false);
        cards.add(workflowCard("01  /  IMPORT", "Choose a log file", "Load a .log or .txt authentication log from your computer."));
        cards.add(workflowCard("02  /  INSPECT", "Review parsed events", "Check the event count and inspect suspicious source IP addresses."));
        cards.add(workflowCard("03  /  INVESTIGATE", "Run threat analysis", "Compare object-oriented and functional detection results, then export alerts."));
        section.add(cards, BorderLayout.CENTER);
        section.setPreferredSize(new Dimension(1200, 210));
        section.setMaximumSize(new Dimension(Integer.MAX_VALUE, 210));
        section.setAlignmentX(Component.LEFT_ALIGNMENT);
        return section;
    }

    private JPanel workflowCard(String eyebrow, String title, String detail) {
        JPanel card = new JPanel();
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setName("workflowCard");
        card.setBackground(PANEL);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER, 1), new EmptyBorder(18, 20, 18, 20)));
        JLabel top = label(eyebrow, 10, Font.BOLD, new Color(190, 157, 255));
        JLabel name = label(title, 17, Font.BOLD, WHITE);
        JLabel desc = label("<html><div style='width:260px'>" + detail + "</div></html>", 12, Font.PLAIN, MUTED);
        card.add(top); card.add(Box.createVerticalStrut(13)); card.add(name);
        card.add(Box.createVerticalStrut(8)); card.add(desc);
        card.addMouseListener(new MouseAdapter() {
            @Override public void mouseEntered(MouseEvent e) {
                card.setBackground(darkMode ? new Color(39, 27, 78) : new Color(235, 226, 255));
                card.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(VIOLET, 2), new EmptyBorder(17, 19, 17, 19)));
                setWorkflowCardText(card, darkMode);
            }
            @Override public void mouseExited(MouseEvent e) {
                card.setBackground(darkMode ? PANEL : Color.WHITE);
                card.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(BORDER, 1), new EmptyBorder(18, 20, 18, 20)));
                setWorkflowCardText(card, darkMode);
            }
        });
        return card;
    }

    private void setWorkflowCardText(Container card, boolean dark) {
        for (Component child : card.getComponents()) {
            if (child instanceof JLabel) {
                JLabel label = (JLabel) child;
                String value = label.getText() == null ? "" : label.getText();
                if (value.startsWith("01") || value.startsWith("02") || value.startsWith("03"))
                    label.setForeground(dark ? new Color(190, 157, 255) : new Color(105, 67, 170));
                else if (label.getFont().getSize() >= 16)
                    label.setForeground(dark ? WHITE : new Color(37, 31, 57));
                else
                    label.setForeground(dark ? MUTED : new Color(91, 82, 116));
            }
        }
    }

    private void installWindowWideSmoothScrolling() {
        smoothScrollTimer = new Timer(12, e -> {
            if (mainScrollPane == null) return;
            JScrollBar bar = mainScrollPane.getVerticalScrollBar();
            int current = bar.getValue();
            int difference = smoothScrollTarget - current;
            if (Math.abs(difference) <= 1) {
                bar.setValue(smoothScrollTarget);
                smoothScrollTimer.stop();
            } else {
                bar.setValue(current + Math.max(-42, Math.min(42, (int) Math.round(difference * 0.24))));
            }
        });
        Toolkit.getDefaultToolkit().addAWTEventListener(event -> {
            if (!(event instanceof java.awt.event.MouseWheelEvent) || mainScrollPane == null) return;
            java.awt.event.MouseWheelEvent wheel = (java.awt.event.MouseWheelEvent) event;
            if (!SwingUtilities.isDescendingFrom((Component) wheel.getSource(), this)) return;
            wheel.consume();
            JScrollBar bar = mainScrollPane.getVerticalScrollBar();
            if (!smoothScrollTimer.isRunning()) smoothScrollTarget = bar.getValue();
            smoothScrollTarget += wheel.getWheelRotation() * 105;
            smoothScrollTarget = Math.max(bar.getMinimum(), Math.min(bar.getMaximum() - bar.getVisibleAmount(), smoothScrollTarget));
            if (!smoothScrollTimer.isRunning()) smoothScrollTimer.start();
        }, AWTEvent.MOUSE_WHEEL_EVENT_MASK);
    }

    private JPanel createHero() {
        AnimatedHero hero = new AnimatedHero();
        hero.setLayout(new BorderLayout(20, 10));
        hero.setBorder(new EmptyBorder(28, 34, 26, 34));
        JPanel copy = new JPanel(); copy.setOpaque(false);
        copy.setLayout(new BoxLayout(copy, BoxLayout.Y_AXIS));
        copy.add(label("SECURITY OPERATIONS  /  AUTHENTICATION INTELLIGENCE", 10, Font.BOLD, new Color(213, 195, 255)));
        copy.add(Box.createVerticalStrut(12));
        copy.add(label("Every signal matters.", 38, Font.BOLD, WHITE));
        copy.add(label("Find the breach before it begins.", 29, Font.BOLD, new Color(201, 157, 255)));
        copy.add(Box.createVerticalStrut(9));
        copy.add(label("Analyze authentication patterns. Detect brute-force attacks. Stay one step ahead.", 14, Font.PLAIN, new Color(226, 216, 247)));
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 18, 22)); actions.setOpaque(false);
        openButton.setPreferredSize(new Dimension(210, 58));
        generateButton.setPreferredSize(new Dimension(210, 58));
        actions.add(openButton); actions.add(generateButton);
        copy.add(actions);
        JPanel visual = new JPanel(new BorderLayout(0, 4)); visual.setOpaque(false);
        visual.setPreferredSize(new Dimension(230, 190));
        visual.add(new RadarVisual(), BorderLayout.CENTER);
        JLabel caption = label("LIVE THREAT RADAR   /   ENGINE ONLINE", 9, Font.BOLD, new Color(225, 210, 255));
        caption.setHorizontalAlignment(SwingConstants.CENTER);
        visual.add(caption, BorderLayout.SOUTH);
        hero.add(copy, BorderLayout.CENTER); hero.add(visual, BorderLayout.EAST);
        return hero;
    }

    private class RadarVisual extends JPanel {
        RadarVisual() { setOpaque(false); }
        @Override protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int d = Math.min(getWidth() - 24, getHeight() - 12);
            int x = (getWidth() - d) / 2, y = (getHeight() - d) / 2;
            g.setColor(new Color(196, 164, 255, 20));
            g.fill(new Ellipse2D.Double(x, y, d, d));
            g.setStroke(new BasicStroke(1.1f));
            for (int i = 0; i < 4; i++) {
                int inset = i * d / 8;
                g.setColor(new Color(220, 201, 255, 65 - i * 10));
                g.draw(new Ellipse2D.Double(x + inset, y + inset, d - inset * 2, d - inset * 2));
            }
            g.setColor(new Color(220, 201, 255, 55));
            g.drawLine(x + d / 2, y + 4, x + d / 2, y + d - 4);
            g.drawLine(x + 4, y + d / 2, x + d - 4, y + d / 2);
            double angle = animationPhase * Math.PI * 2;
            g.setPaint(new GradientPaint(x + d / 2, y + d / 2,
                    new Color(183, 137, 255, 145), x + d, y + d / 2,
                    new Color(183, 137, 255, 0)));
            g.fill(new java.awt.geom.Arc2D.Double(x + 3, y + 3, d - 6, d - 6,
                    -Math.toDegrees(angle), -72, java.awt.geom.Arc2D.PIE));
            int px = x + d / 2 + (int)(Math.cos(angle) * d * .31);
            int py = y + d / 2 - (int)(Math.sin(angle) * d * .31);
            g.setColor(new Color(255, 255, 255, 235));
            g.fill(new Ellipse2D.Double(px - 4, py - 4, 8, 8));
            g.setColor(new Color(190, 145, 255, 100));
            g.fill(new Ellipse2D.Double(px - 10, py - 10, 20, 20));
            g.dispose();
        }
    }

    private class AnimatedHero extends JPanel {
        AnimatedHero() { setOpaque(false); }
        @Override protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = getWidth(), h = getHeight();
            g.setPaint(new GradientPaint(0, 0, new Color(91, 48, 174),
                    w, h, new Color(29, 18, 77)));
            g.fill(new RoundRectangle2D.Float(0, 0, w, h, 25, 25));
            g.setColor(new Color(180, 122, 255, 35));
            g.fill(new Ellipse2D.Float((float)(w * .69 + Math.sin(animationPhase * 6) * 16),
                    -48, 210, 210));
            g.setColor(new Color(255, 94, 202, 24));
            g.fill(new Ellipse2D.Float(w - 180, h - 90, 230, 180));
            g.setStroke(new BasicStroke(1.2f));
            g.setColor(new Color(225, 201, 255, 45));
            for (int i = 0; i < 5; i++) {
                int x = (int)(w * .70 + i * 25 + Math.sin(animationPhase * 5 + i) * 5);
                g.drawLine(x, 12, x + 35, h - 12);
            }
            g.dispose();
        }
    }

    private JPanel createDashboard() {
        JPanel dashboard = new JPanel(new BorderLayout(0, 18));
        dashboard.setOpaque(false);
        dashboard.add(createStats(), BorderLayout.NORTH);

        JPanel content = new JPanel(new BorderLayout(0, 12));
        content.setOpaque(false);
        content.add(createAnalysisStrip(), BorderLayout.NORTH);
        content.add(createAlertPanel(), BorderLayout.CENTER);
        dashboard.add(content, BorderLayout.CENTER);
        return dashboard;
    }

    private JPanel createStats() {
        JPanel stats = new JPanel(new GridLayout(1, 4, 16, 0));
        stats.setOpaque(false);
        stats.add(createMetric("LOG EVENTS", entriesValue, "TOTAL PARSED", new Color(93, 57, 166), new Color(65, 42, 123)));
        stats.add(createMetric("THREATS FOUND", alertsValue, "DETECTION RESULTS", new Color(104, 69, 183), new Color(71, 47, 139)));
        stats.add(createMetric("HIGH SEVERITY", highValue, "PRIORITY REVIEW", new Color(124, 65, 157), new Color(83, 43, 125)));
        stats.add(createMetric("FAILED LOGINS", failuresValue, "AUTHENTICATION EVENTS", new Color(79, 57, 148), new Color(54, 39, 106)));
        return stats;
    }

    private JPanel createMetric(String title, JLabel value, String detail, Color c1, Color c2) {
        GradientCard card = new GradientCard(c1, c2);
        card.setLayout(new BorderLayout(0, 7));
        card.setBorder(new EmptyBorder(19, 21, 18, 21));
        card.add(label(title, 9, Font.BOLD, new Color(238, 229, 255)), BorderLayout.NORTH);
        value.setFont(new Font("Segoe UI", Font.BOLD, 34));
        value.setForeground(Color.WHITE);
        card.add(value, BorderLayout.CENTER);
        card.add(label(detail, 8, Font.BOLD, new Color(235, 222, 255)), BorderLayout.SOUTH);
        return card;
    }

    private class GradientCard extends JPanel {
        private final Color first, second;
        GradientCard(Color first, Color second) {
            this.first = first; this.second = second; setOpaque(false);
        }
        @Override protected void paintComponent(Graphics graphics) {
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setPaint(new GradientPaint(0, 0, first.darker(), getWidth(), getHeight(), second.darker()));
            g.fill(new RoundRectangle2D.Float(0, 0, getWidth(), getHeight(), 20, 20));
            g.setColor(new Color(255, 255, 255, 24));
            g.fill(new Ellipse2D.Float(getWidth() - 65, -30, 105, 105));
            g.dispose();
            super.paintComponent(graphics);
        }
    }

    private JPanel createAnalysisStrip() {
        JPanel strip = new JPanel(new BorderLayout(12, 0));
        strip.setOpaque(false);
        JPanel left = new JPanel();
        left.setOpaque(false);
        left.setLayout(new BoxLayout(left, BoxLayout.Y_AXIS));
        left.add(label("Threat intelligence", 22, Font.BOLD, WHITE));
        left.add(Box.createVerticalStrut(4));
        left.add(label("A live view of suspicious authentication behaviour.", 13, Font.PLAIN, MUTED));

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 9, 0));
        controls.setOpaque(false);
        filterField.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        filterField.setForeground(WHITE);
        filterField.setCaretColor(CYAN);
        filterField.setBackground(PANEL_2);
        filterField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER), new EmptyBorder(8, 10, 8, 10)));
        filterField.setPreferredSize(new Dimension(190, 42));
        analyzerBox.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        analyzerBox.setForeground(WHITE);
        analyzerBox.setBackground(PANEL_2);
        analyzerBox.setPreferredSize(new Dimension(190, 42));
        analyzerBox.setMinimumSize(new Dimension(190, 42));
        analyzerBox.setMaximumSize(new Dimension(190, 42));
        analyzerBox.setFocusable(true);
        analyzerBox.setEditable(false);
        analyzerBox.setOpaque(true);
        analyzerBox.setBorder(BorderFactory.createLineBorder(BORDER));

        // Keep the standard Swing combo-box behaviour, but paint the arrow
        // ourselves so the operating-system look and feel cannot add a white box.
        analyzerBox.setUI(new BasicComboBoxUI() {
            // Paint the closed/selected value ourselves. Some Windows look-and-feels
            // ignore the JComboBox renderer foreground in this area, causing the
            // selected text to disappear in light mode.
            @Override
            public void paintCurrentValue(Graphics graphics, Rectangle bounds, boolean hasFocus) {
                Graphics2D g = (Graphics2D) graphics.create();
                g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING,
                        RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
                Color fieldBackground = darkMode ? PANEL_2 : Color.WHITE;
                Color fieldForeground = darkMode ? WHITE : new Color(35, 30, 55);
                g.setColor(fieldBackground);
                g.fillRect(bounds.x, bounds.y, bounds.width, bounds.height);
                Object selectedValue = analyzerBox.getSelectedItem();
                if (selectedValue != null) {
                    g.setFont(new Font("Segoe UI", Font.PLAIN, 13));
                    g.setColor(fieldForeground);
                    FontMetrics metrics = g.getFontMetrics();
                    int textX = bounds.x + 10;
                    int textY = bounds.y + (bounds.height - metrics.getHeight()) / 2
                            + metrics.getAscent();
                    g.drawString(selectedValue.toString(), textX, textY);
                }
                g.dispose();
            }

            @Override
            protected JButton createArrowButton() {
                JButton arrow = new JButton() {
                    @Override
                    public Dimension getPreferredSize() {
                        return new Dimension(34, 40);
                    }

                    @Override
                    protected void paintComponent(Graphics graphics) {
                        Graphics2D g = (Graphics2D) graphics.create();
                        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING,
                                RenderingHints.VALUE_ANTIALIAS_ON);
                        Color fill = darkMode ? PANEL_2 : Color.WHITE;
                        Color line = darkMode ? BORDER : new Color(190, 182, 207);
                        Color glyph = darkMode ? WHITE : new Color(48, 40, 66);
                        g.setColor(fill);
                        g.fillRect(0, 0, getWidth(), getHeight());
                        g.setColor(line);
                        g.drawLine(0, 0, 0, getHeight());
                        int cx = getWidth() / 2;
                        int cy = getHeight() / 2;
                        g.setColor(glyph);
                        g.fillPolygon(
                                new int[]{cx - 4, cx + 4, cx},
                                new int[]{cy - 2, cy - 2, cy + 3}, 3);
                        g.dispose();
                    }
                };
                arrow.setUI(new javax.swing.plaf.basic.BasicButtonUI());
                arrow.setFocusable(false);
                arrow.setContentAreaFilled(false);
                arrow.setBorderPainted(false);
                arrow.setOpaque(false);
                arrow.setToolTipText("Choose analysis engine");
                return arrow;
            }
        });

        // The renderer controls both popup rows and the currently selected value.
        analyzerBox.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> list, Object value,
                    int index, boolean selected, boolean focus) {
                JLabel cell = (JLabel) super.getListCellRendererComponent(
                        list, value, index, selected, focus);
                cell.setOpaque(true);
                cell.setFont(new Font("Segoe UI", Font.PLAIN, 13));
                cell.setForeground(darkMode ? WHITE : new Color(35, 30, 55));
                cell.setBackground(selected
                        ? (darkMode ? new Color(78, 57, 125) : new Color(220, 208, 248))
                        : (darkMode ? PANEL_2 : Color.WHITE));
                cell.setBorder(new EmptyBorder(7, 9, 7, 9));
                return cell;
            }
        });

        // Clicking the value area opens the popup too; the arrow retains its
        // normal BasicComboBoxUI action.
        analyzerBox.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseReleased(MouseEvent e) {
                if (SwingUtilities.isLeftMouseButton(e)
                        && e.getX() < analyzerBox.getWidth() - 36) {
                    SwingUtilities.invokeLater(() -> {
                        if (analyzerBox.isShowing() && !analyzerBox.isPopupVisible()) {
                            analyzerBox.setPopupVisible(true);
                        }
                    });
                }
            }
        });
        analyzeButton.setPreferredSize(new Dimension(142, 40));
        exportButton.setPreferredSize(new Dimension(132, 40));
        controls.add(analyzeButton);
        controls.add(exportButton);
        controls.add(label("IP FILTER", 11, Font.BOLD, MUTED));
        controls.add(filterField);
        controls.add(label("ENGINE", 11, Font.BOLD, MUTED));
        controls.add(analyzerBox);

        strip.add(left, BorderLayout.WEST);
        strip.add(controls, BorderLayout.EAST);
        return strip;
    }

    private JPanel createAlertPanel() {
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.setBackground(PANEL);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER), new EmptyBorder(10, 10, 10, 10)));

        JPanel heading = new JPanel(new BorderLayout());
        heading.setOpaque(false);
        heading.add(label("DETECTED SECURITY ALERTS", 11, Font.BOLD, MUTED), BorderLayout.WEST);
        resultCount.setFont(new Font("Segoe UI", Font.BOLD, 11));
        resultCount.setForeground(CYAN);
        heading.add(resultCount, BorderLayout.EAST);

        alertTable.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        alertTable.setForeground(WHITE);
        alertTable.setBackground(PANEL);
        alertTable.setRowHeight(48);
        alertTable.setFillsViewportHeight(true);
        alertTable.setShowVerticalLines(false);
        alertTable.setShowHorizontalLines(true);
        alertTable.setGridColor(new Color(48, 42, 76));
        alertTable.setSelectionBackground(new Color(66, 48, 105));
        alertTable.setSelectionForeground(Color.WHITE);
        alertTable.setIntercellSpacing(new Dimension(0, 1));
        alertTable.setRowSorter(sorter);
        alertTable.getTableHeader().setFont(new Font("Segoe UI", Font.BOLD, 11));
        alertTable.getTableHeader().setForeground(new Color(190, 177, 220));
        alertTable.getTableHeader().setBackground(PANEL_2);
        alertTable.getTableHeader().setPreferredSize(new Dimension(0, 42));
        alertTable.getTableHeader().setReorderingAllowed(false);
        alertTable.getTableHeader().setBorder(new EmptyBorder(8, 6, 8, 6));
        alertTable.getTableHeader().setOpaque(true);
        alertTable.getTableHeader().setDefaultRenderer(new DefaultTableCellRenderer() {
            @Override public Component getTableCellRendererComponent(JTable table, Object value,
                    boolean selected, boolean focus, int row, int column) {
                JLabel cell = (JLabel) super.getTableCellRendererComponent(
                        table, value, selected, focus, row, column);
                cell.setOpaque(true);
                cell.setBackground(darkMode ? PANEL_2 : new Color(226, 220, 240));
                cell.setForeground(darkMode ? new Color(205, 193, 228) : new Color(65, 53, 91));
                cell.setFont(new Font("Segoe UI", Font.BOLD, 11));
                cell.setBorder(new EmptyBorder(8, 10, 8, 6));
                return cell;
            }
        });

        JScrollPane scroll = new JScrollPane(alertTable);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.getViewport().setBackground(PANEL);
        panel.add(heading, BorderLayout.NORTH);
        panel.add(scroll, BorderLayout.CENTER);
        return panel;
    }

    private void configureTable() {
        alertTable.setDefaultRenderer(Object.class, new SeverityRenderer());
        alertTable.getColumnModel().getColumn(0).setPreferredWidth(150);
        alertTable.getColumnModel().getColumn(1).setPreferredWidth(130);
        alertTable.getColumnModel().getColumn(2).setPreferredWidth(95);
        alertTable.getColumnModel().getColumn(3).setPreferredWidth(65);
        alertTable.getColumnModel().getColumn(4).setPreferredWidth(430);
    }

    private class SeverityRenderer extends DefaultTableCellRenderer {
        @Override public Component getTableCellRendererComponent(JTable table, Object value,
                boolean selected, boolean focused, int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, selected, focused, row, column);
            setBorder(new EmptyBorder(0, 9, 0, 7));
            if (selected) {
                c.setBackground(new Color(66, 48, 105));
                c.setForeground(Color.WHITE);
                return c;
            }
            int modelRow = table.convertRowIndexToModel(row);
            String severity = String.valueOf(table.getModel().getValueAt(modelRow, 2));
            c.setBackground(darkMode
                    ? (modelRow % 2 == 0 ? PANEL : PANEL_2)
                    : (modelRow % 2 == 0 ? Color.WHITE : new Color(245, 242, 250)));
            if (column == 2 && "HIGH".equals(severity)) c.setForeground(RED);
            else if (column == 2 && "MEDIUM".equals(severity)) c.setForeground(AMBER);
            else if (column == 2) c.setForeground(GREEN);
            else c.setForeground(darkMode ? WHITE : new Color(37, 31, 57));
            setFont(getFont().deriveFont(column == 2 ? Font.BOLD : Font.PLAIN));
            return c;
        }
    }

    private JPanel createFooter() {
        JPanel footer = new JPanel(new BorderLayout());
        footer.setOpaque(false);
        footer.setBorder(new EmptyBorder(2, 2, 0, 2));
        statusLabel.setFont(new Font("Segoe UI", Font.BOLD, 11));
        statusLabel.setForeground(GREEN);
        fileLabel.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        fileLabel.setForeground(MUTED);
        footer.add(statusLabel, BorderLayout.WEST);
        footer.add(fileLabel, BorderLayout.EAST);
        return footer;
    }

    private JLabel label(String text, int size, int style, Color color) {
        JLabel result = new JLabel(text);
        result.setFont(new Font("Segoe UI", style, size));
        result.setForeground(color);
        return result;
    }

    private static class GlowButton extends JButton {
        private final Color accent;
        private boolean hovered;
        private float hoverProgress = 0f;
        GlowButton(String text, Color accent) {
            super(text);
            this.accent = accent;
            setFont(new Font("Segoe UI", Font.BOLD, 13));
            setForeground(new Color(0, 0, 0, 0));
            setUI(new javax.swing.plaf.basic.BasicButtonUI());
            setBackground(new Color(39, 31, 69));
            setFocusPainted(false);
            setContentAreaFilled(false);
            setBorder(new EmptyBorder(12, 18, 12, 18));
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            addMouseListener(new MouseAdapter() {
                @Override public void mouseEntered(MouseEvent e) { hovered = true; animateHover(); }
                @Override public void mouseExited(MouseEvent e) { hovered = false; animateHover(); }
            });
        }
        private void animateHover() {
            Timer transition = new Timer(15, null);
            transition.addActionListener(ev -> {
                float target = hovered ? 1f : 0f;
                hoverProgress += (target - hoverProgress) * 0.28f;
                if (Math.abs(target - hoverProgress) < 0.025f) {
                    hoverProgress = target;
                    transition.stop();
                }
                repaint();
            });
            transition.start();
        }
        @Override protected void paintComponent(Graphics graphics) {
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            boolean primary = accent.equals(VIOLET);
            Color base = hovered ? accent.brighter() : (primary ? new Color(133, 83, 255) : new Color(45, 34, 78));
            int glowAlpha = !isEnabled() ? 12 : (int)(42 + 58 * hoverProgress);
            g.setColor(new Color(accent.getRed(), accent.getGreen(), accent.getBlue(), glowAlpha));
            g.fill(new RoundRectangle2D.Float(0, 2, getWidth(), getHeight() - 3, 13, 13));
            g.setPaint(new GradientPaint(0, 0, base, getWidth(), getHeight(),
                    hovered ? accent.brighter() : (primary ? new Color(91, 52, 190) : new Color(64, 48, 105))));
            g.fill(new RoundRectangle2D.Float(0, 0, getWidth(), getHeight() - 5, 15, 15));
            if (!primary) {
                g.setColor(new Color(213, 190, 255, 150));
                g.setStroke(new BasicStroke(1.2f));
                g.draw(new RoundRectangle2D.Float(1, 1, getWidth()-3, getHeight()-7, 15, 15));
            }
            g.dispose();
            Graphics2D textLayer = (Graphics2D) graphics.create();
            textLayer.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            textLayer.setFont(getFont());
            textLayer.setColor(Color.WHITE);
            FontMetrics fm = textLayer.getFontMetrics();
            int tx = (getWidth() - fm.stringWidth(getText())) / 2;
            int ty = (getHeight() - fm.getHeight()) / 2 + fm.getAscent() - 2;
            textLayer.drawString(getText(), tx, ty);
            textLayer.dispose();
        }
    }

    private void navigate(String destination) {
        switch (destination) {
            case "OVERVIEW" -> {
                setStatus("OVERVIEW  •  SYSTEM STATUS", GREEN);
                getContentPane().revalidate();
                getContentPane().repaint();
            }
            case "LOG INGESTION" -> openLogFile();
            case "THREAT DETECTION" -> analyzeLogs();
            case "REPORTS" -> exportCSV();
            default -> setStatus("READY", GREEN);
        }
    }

    private void configureActions() {
        openButton.addActionListener(e -> openLogFile());
        generateButton.addActionListener(e -> generateSample());
        analyzeButton.addActionListener(e -> analyzeLogs());
        exportButton.addActionListener(e -> exportCSV());
        themeButton.addActionListener(e -> toggleTheme());
        filterField.getDocument().addDocumentListener(new DocumentListener() {
            private void update() {
                String query = filterField.getText().trim();
                sorter.setRowFilter(query.isEmpty() ? null :
                        RowFilter.regexFilter("(?i)" + Pattern.quote(query), 1));
            }
            @Override public void insertUpdate(DocumentEvent e) { update(); }
            @Override public void removeUpdate(DocumentEvent e) { update(); }
            @Override public void changedUpdate(DocumentEvent e) { update(); }
        });
    }

    private void openLogFile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Select a Log File");
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION)
            loadFile(chooser.getSelectedFile().toPath());
    }

    private void loadFile(Path path) {
        setBusy(true, "LOADING LOG FILE...");
        SwingWorker<List<LogEntry>, Void> worker = new SwingWorker<>() {
            @Override protected List<LogEntry> doInBackground() throws Exception {
                return LogParser.parseFile(path);
            }
            @Override protected void done() {
                try {
                    entries = get();
                    alerts.clear();
                    currentFile = path;
                    refreshTable();
                    updateStatistics();
                    fileLabel.setText(path.getFileName().toString());
                    setStatus("LOADED " + entries.size() + " VALID LOG ENTRIES", CYAN);
                    if (entries.isEmpty()) JOptionPane.showMessageDialog(MainWindow.this,
                            "No valid log entries were found.", "Empty Log File", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    showError("Unable to load the log file: " + getErrorMessage(ex));
                } finally { setBusy(false, statusLabel.getText()); }
            }
        };
        worker.execute();
    }

    private void generateSample() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Save Generated Sample Log");
        chooser.setSelectedFile(new java.io.File("sample.log"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path path = chooser.getSelectedFile().toPath();
        setBusy(true, "GENERATING SAMPLE LOG...");
        SwingWorker<List<LogEntry>, Void> worker = new SwingWorker<>() {
            @Override protected List<LogEntry> doInBackground() throws Exception {
                List<String> lines = LogGenerator.generate(5000, 1L);
                LogGenerator.writeToFile(lines, path);
                return LogParser.parseFile(path);
            }
            @Override protected void done() {
                try {
                    entries = get();
                    alerts.clear();
                    currentFile = path;
                    refreshTable();
                    updateStatistics();
                    fileLabel.setText(path.getFileName().toString());
                    setStatus("SAMPLE LOG GENERATED SUCCESSFULLY", GREEN);
                } catch (Exception ex) {
                    showError("Sample generation failed: " + getErrorMessage(ex));
                } finally { setBusy(false, statusLabel.getText()); }
            }
        };
        worker.execute();
    }

    private void analyzeLogs() {
        if (entries.isEmpty()) {
            JOptionPane.showMessageDialog(this,
                    "Please load a valid log file or generate a sample first.",
                    "No Log Data", JOptionPane.WARNING_MESSAGE);
            return;
        }
        String selected = (String) analyzerBox.getSelectedItem();
        LogAnalyzer analyzer = "Functional".equals(selected)
                ? new FunctionalAnalyzer() : AnalyzerEngine.withDefaults();
        setBusy(true, "ANALYZING AUTHENTICATION EVENTS...");
        SwingWorker<List<Alert>, Void> worker = new SwingWorker<>() {
            @Override protected List<Alert> doInBackground() { return analyzer.analyze(entries); }
            @Override protected void done() {
                try {
                    alerts = get();
                    refreshTable();
                    updateStatistics();
                    setStatus(analyzer.name().toUpperCase() + " ANALYSIS COMPLETE  •  "
                            + alerts.size() + " ALERTS", CYAN);
                    if (alerts.isEmpty()) JOptionPane.showMessageDialog(MainWindow.this,
                            "No suspicious activity detected.", "Analysis Complete",
                            JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    showError("Analysis failed: " + getErrorMessage(ex));
                } finally { setBusy(false, statusLabel.getText()); }
            }
        };
        worker.execute();
    }

    private void refreshTable() {
        tableModel.setRowCount(0);
        for (Alert alert : alerts) tableModel.addRow(new Object[]{
                alert.attackType(), alert.ip(), alert.severity(), alert.count(), alert.description()
        });
        resultCount.setText(alerts.size() + (alerts.size() == 1 ? " ALERT" : " ALERTS"));
    }

    private void updateStatistics() {
        entriesValue.setText(String.valueOf(entries.size()));
        alertsValue.setText(String.valueOf(alerts.size()));
        highValue.setText(String.valueOf(alerts.stream()
                .filter(a -> a.severity() == Severity.HIGH).count()));
        failuresValue.setText(String.valueOf(entries.stream()
                .filter(e -> e.type() == EventType.FAILED_LOGIN).count()));
        updateButtons();
    }

    private void exportCSV() {
        if (alerts.isEmpty()) {
            JOptionPane.showMessageDialog(this,
                    "There are no alerts to export. Run an analysis first.",
                    "Nothing to Export", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export Alerts as CSV");
        chooser.setSelectedFile(new java.io.File("security-alerts.csv"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path path = chooser.getSelectedFile().toPath();
        try (BufferedWriter writer = Files.newBufferedWriter(path, StandardCharsets.UTF_8)) {
            writer.write("Attack Type,IP Address,Severity,Count,Description");
            writer.newLine();
            for (Alert alert : alerts) {
                writer.write(csv(alert.attackType()) + "," + csv(alert.ip()) + ","
                        + csv(alert.severity().toString()) + "," + alert.count() + ","
                        + csv(alert.description()));
                writer.newLine();
            }
            setStatus("CSV EXPORTED  •  " + path.getFileName(), GREEN);
            JOptionPane.showMessageDialog(this, "Alerts exported successfully.",
                    "Export Complete", JOptionPane.INFORMATION_MESSAGE);
        } catch (IOException ex) { showError("CSV export failed: " + ex.getMessage()); }
    }

    private String csv(String value) { return "\"" + value.replace("\"", "\"\"") + "\""; }

    private void setBusy(boolean busy, String message) {
        openButton.setEnabled(!busy);
        generateButton.setEnabled(!busy);
        analyzeButton.setEnabled(!busy && !entries.isEmpty());
        analyzerBox.setEnabled(!busy);
        exportButton.setEnabled(!busy && !alerts.isEmpty());
        for (JButton button : new JButton[]{openButton, generateButton, analyzeButton, exportButton}) {
            button.setForeground(Color.WHITE);
        }
        statusLabel.setText(message);
        setCursor(Cursor.getPredefinedCursor(busy ? Cursor.WAIT_CURSOR : Cursor.DEFAULT_CURSOR));
    }

    private void updateButtons() {
        analyzeButton.setEnabled(!entries.isEmpty());
        exportButton.setEnabled(!alerts.isEmpty());
        for (JButton button : new JButton[]{openButton, generateButton, analyzeButton, exportButton}) {
            button.setForeground(Color.WHITE);
            button.repaint();
        }
    }

    private void toggleTheme() {
        darkMode = !darkMode;
        applyThemeToTree(getContentPane());
        themeButton.setText(darkMode ? "Light mode" : "Dark mode");
        analyzerBox.setBackground(darkMode ? PANEL_2 : Color.WHITE);
        analyzerBox.setForeground(darkMode ? WHITE : new Color(35, 30, 55));
        analyzerBox.revalidate();
        analyzerBox.repaint();
        if (analyzerBox.isPopupVisible()) {
            analyzerBox.hidePopup();
            analyzerBox.showPopup();
        }
        alertTable.repaint();
        repaint();
    }

    private void applyThemeToTree(Component component) {
        Color page = darkMode ? BG : new Color(242, 241, 249);
        Color panel = darkMode ? PANEL : Color.WHITE;
        Color panelAlt = darkMode ? PANEL_2 : new Color(232, 228, 244);
        Color foreground = darkMode ? WHITE : new Color(37, 31, 57);
        Color secondary = darkMode ? MUTED : new Color(91, 82, 116);

        if (component instanceof AnimatedHero) {
            // Keep the signature hero artwork vivid in both themes.
        } else if (component instanceof JPanel) {
            JPanel panelComponent = (JPanel) component;
            if ("workflowCard".equals(panelComponent.getName())) {
                panelComponent.setBackground(darkMode ? PANEL : Color.WHITE);
                panelComponent.setBorder(BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(BORDER, 1), new EmptyBorder(18, 20, 18, 20)));
                setWorkflowCardText(panelComponent, darkMode);
            } else {
                component.setBackground(page);
                if (panelComponent.isOpaque()) component.setBackground(panel);
            }
        }
        if (component instanceof JLabel) {
            JLabel textLabel = (JLabel) component;
            String t = textLabel.getText() == null ? "" : textLabel.getText();
            // The hero and metric cards retain white typography because their
            // backgrounds remain purple gradients in both light and dark mode.
            if (isOnPurpleArtwork(textLabel)) {
                // Preserve the original high-contrast foreground colour.
            } else if (t.contains("READY") || t.contains("●")) {
                textLabel.setForeground(darkMode ? GREEN : new Color(22, 130, 91));
            } else if (t.contains("CRYPTIX")) {
                textLabel.setForeground(foreground);
            } else {
                textLabel.setForeground(secondary);
            }
        }
        if (component instanceof JTextField) {
            component.setBackground(panelAlt);
            component.setForeground(foreground);
        }
        if (component instanceof JComboBox<?>) {
            JComboBox<?> combo = (JComboBox<?>) component;
            combo.setBackground(panelAlt);
            combo.setForeground(foreground);

        }
        if (component instanceof JTable) {
            component.setBackground(panel);
            component.setForeground(foreground);
            ((JTable) component).getTableHeader().setBackground(panelAlt);
            ((JTable) component).getTableHeader().setForeground(secondary);
        }
        if (component instanceof JScrollPane) {
            ((JScrollPane) component).getViewport().setBackground(panel);
        }
        if (component instanceof Container) {
            for (Component child : ((Container) component).getComponents()) applyThemeToTree(child);
        }
    }


    private boolean isOnPurpleArtwork(Component component) {
        Container parent = component.getParent();
        while (parent != null) {
            if (parent instanceof AnimatedHero || parent instanceof GradientCard) return true;
            parent = parent.getParent();
        }
        return false;
    }

    private void setStatus(String message, Color color) {
        statusLabel.setText(message);
        statusLabel.setForeground(color);
    }

    private String getErrorMessage(Exception ex) {
        Throwable cause = ex.getCause();
        return cause == null ? ex.getMessage() : cause.getMessage();
    }

    private void showError(String message) {
        setStatus("SYSTEM ERROR", RED);
        JOptionPane.showMessageDialog(this, message, "Error", JOptionPane.ERROR_MESSAGE);
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            try { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
                UIManager.put("ComboBox.background", PANEL_2);
                UIManager.put("ComboBox.foreground", WHITE);
                UIManager.put("ComboBox.selectionBackground", new Color(78, 57, 125));
                UIManager.put("ComboBox.selectionForeground", Color.WHITE);
                UIManager.put("TableHeader.background", PANEL_2);
                UIManager.put("TableHeader.foreground", MUTED);
            }
            catch (Exception ignored) { }
            new MainWindow().setVisible(true);
        });
    }
}
