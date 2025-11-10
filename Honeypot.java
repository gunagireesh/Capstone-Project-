import java.io.*;
import java.net.*;
import java.sql.*;
import java.text.SimpleDateFormat;
import java.util.*;

// ----------------- ABSTRACTION -----------------
abstract class BaseHoneypot {
    protected final int port;
    public BaseHoneypot(int port) { this.port = port; }
    public abstract void start();
}

// ----------------- ENCAPSULATION & INHERITANCE -----------------
public class Honeypot extends BaseHoneypot {
    private final DatabaseHandler dbHandler;
    private final File logFile = new File("honeypot_log.txt");

    public Honeypot(int port) {
        super(port);
        this.dbHandler = new DatabaseHandler();
    }

    // Encapsulated logging (file + DB)
    private void logConnection(String clientIp, String data, String timestamp) {
        // append to text file
        try (FileWriter fw = new FileWriter(logFile, true);
             BufferedWriter bw = new BufferedWriter(fw);
             PrintWriter out = new PrintWriter(bw)) {

            out.println("[" + timestamp + "] IP: " + clientIp);
            out.println(data);
            out.println("=============================================");

        } catch (IOException e) {
            System.err.println("Failed to write to text log: " + e.getMessage());
            e.printStackTrace();
        }

        // insert into DB
        dbHandler.insertLog(clientIp, data, timestamp);
    }

    // ---------- POLYMORPHISM: concrete start() implementation ----------
    @Override
    public void start() {
        try (ServerSocket serverSocket = new ServerSocket(port)) {
            System.out.println("Honeypot running on port " + port + ". Waiting for connections...");
            while (true) {
                final Socket clientSocket = serverSocket.accept();
                // handle each connection in its own thread so server stays responsive
                new Thread(() -> handleClient(clientSocket)).start();
            }
        } catch (IOException e) {
            System.err.println("Server socket error: " + e.getMessage());
            e.printStackTrace();
        }
    }

    // handle a single client connection (reads headers, optional body, logs, replies)
    private void handleClient(Socket clientSocket) {
        String clientIp = clientSocket.getInetAddress().getHostAddress();
        try (
                Socket sock = clientSocket; // auto-close
                BufferedReader in = new BufferedReader(new InputStreamReader(sock.getInputStream(), "UTF-8"));
                BufferedWriter out = new BufferedWriter(new OutputStreamWriter(sock.getOutputStream(), "UTF-8"))
        ) {
            StringBuilder rawRequest = new StringBuilder();

            // 1) Read request line
            String line = in.readLine();
            if (line == null) {
                sock.close();
                return;
            }
            rawRequest.append(line).append("\r\n");
            String requestLine = line;

            // 2) Read headers
            Map<String, String> headers = new HashMap<>();
            while ((line = in.readLine()) != null) {
                rawRequest.append(line).append("\r\n");
                if (line.isEmpty()) break; // end of headers
                int idx = line.indexOf(':');
                if (idx > 0) {
                    String name = line.substring(0, idx).trim();
                    String value = line.substring(idx + 1).trim();
                    headers.put(name.toLowerCase(Locale.ROOT), value);
                }
            }

            // 3) If Content-Length present, read body (that many chars)
            String body = "";
            String cl = headers.get("content-length");
            if (cl != null) {
                try {
                    int contentLength = Integer.parseInt(cl);
                    char[] buf = new char[contentLength];
                    int read = 0;
                    while (read < contentLength) {
                        int r = in.read(buf, read, contentLength - read);
                        if (r == -1) break;
                        read += r;
                    }
                    body = new String(buf, 0, Math.max(0, read));
                    rawRequest.append(body);
                } catch (NumberFormatException nfe) {
                    // ignore malformed content-length
                }
            }

            // Compose a captured data string
            StringBuilder dataCaptured = new StringBuilder();
            dataCaptured.append(requestLine).append("\r\n");
            for (Map.Entry<String, String> h : headers.entrySet()) {
                dataCaptured.append(h.getKey()).append(": ").append(h.getValue()).append("\r\n");
            }
            dataCaptured.append("\r\n");
            if (!body.isEmpty()) dataCaptured.append(body).append("\r\n");

            String timestamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new java.util.Date());

            logConnection(clientIp, dataCaptured.toString(), timestamp);
            System.out.println("[" + timestamp + "] Logged from " + clientIp);

            // 4) Send a minimal HTTP response (so curl / browsers won't report "Empty reply")
            String responseBody = "Honeypot: request logged\n";
            byte[] responseBodyBytes = responseBody.getBytes("UTF-8");
            String response =
                    "HTTP/1.1 200 OK\r\n" +
                    "Content-Type: text/plain; charset=utf-8\r\n" +
                    "Content-Length: " + responseBodyBytes.length + "\r\n" +
                    "Connection: close\r\n" +
                    "\r\n";
            out.write(response);
            out.write(responseBody);
            out.flush();

        } catch (IOException e) {
            System.err.println("Error handling client " + clientIp + ": " + e.getMessage());
            e.printStackTrace();
        }
    }

    // utility to dump logs from DB (for quick checks)
    public void showLogs() {
        dbHandler.displayLogs();
    }

    // --------- main ----------
    public static void main(String[] args) {
        // default port 8080
        int port = 8080;
        Honeypot hp = new Honeypot(port);
        // run server in background thread so user can still call showLogs if desired
        Thread serverThread = new Thread(hp::start);
        serverThread.setDaemon(false);
        serverThread.start();

        // optional: you can remove the following interactive loop if you don't want it
        // This loop allows you to type "show" to print DB logs or "exit" to stop.
        try (BufferedReader console = new BufferedReader(new InputStreamReader(System.in))) {
            String cmd;
            System.out.println("Type 'show' to print DB logs, 'exit' to quit.");
            while ((cmd = console.readLine()) != null) {
                cmd = cmd.trim().toLowerCase(Locale.ROOT);
                if (cmd.equals("show")) {
                    hp.showLogs();
                } else if (cmd.equals("exit")) {
                    System.out.println("Exiting...");
                    System.exit(0);
                } else if (!cmd.isEmpty()) {
                    System.out.println("Unknown command. Type 'show' or 'exit'.");
                }
            }
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
}


// ----------------- ENCAPSULATION: Database handler -----------------
class DatabaseHandler {
    private static final String DB_URL = "jdbc:sqlite:honeypot.db";

    public DatabaseHandler() {
        // Try to load driver if possible (works with many sqlite-jdbc jars)
        try {
            Class.forName("org.sqlite.JDBC");
        } catch (ClassNotFoundException e) {
            // Not fatal here; driver may still be auto-registered if jar is on classpath.
            System.err.println("SQLite JDBC driver class not found via Class.forName(). " +
                    "Ensure sqlite-jdbc jar is on the classpath. Continuing and hoping for auto-registration.");
        }
        createTableIfNotExists();
    }

    private void createTableIfNotExists() {
        String sql = "CREATE TABLE IF NOT EXISTS logs (" +
                "id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "ip TEXT NOT NULL," +
                "data TEXT," +
                "timestamp TEXT NOT NULL" +
                ")";
        try (Connection conn = DriverManager.getConnection(DB_URL);
             Statement stmt = conn.createStatement()) {
            stmt.execute(sql);
        } catch (SQLException e) {
            System.err.println("Failed to create table or open DB: " + e.getMessage());
            e.printStackTrace();
        }
    }

    public void insertLog(String ip, String data, String timestamp) {
        String sql = "INSERT INTO logs (ip, data, timestamp) VALUES (?, ?, ?)";
        try (Connection conn = DriverManager.getConnection(DB_URL);
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setString(1, ip);
            pstmt.setString(2, data);
            pstmt.setString(3, timestamp);
            pstmt.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Failed to insert log: " + e.getMessage());
            e.printStackTrace();
        }
    }

    public void displayLogs() {
        String sql = "SELECT id, ip, timestamp, substr(data,1,500) as preview FROM logs ORDER BY id DESC LIMIT 50";
        try (Connection conn = DriverManager.getConnection(DB_URL);
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {

            System.out.println("\n=== Stored Honeypot Logs (last up to 50) ===");
            while (rs.next()) {
                System.out.println("ID: " + rs.getInt("id")
                        + " | IP: " + rs.getString("ip")
                        + " | Time: " + rs.getString("timestamp"));
                System.out.println("Preview: ");
                System.out.println(rs.getString("preview"));
                System.out.println("--------------------------------------------------");
            }

        } catch (SQLException e) {
            System.err.println("Failed to read logs: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
