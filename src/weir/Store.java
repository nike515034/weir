package weir;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.function.Consumer;

/**
 * Append-only project file. Bodies are read back on demand so memory stays flat.
 * Record: int length | byte type | int metaLength | meta | payload.
 */
final class Store implements Closeable {
    private static final byte[] MAGIC = "WEIR0001".getBytes(StandardCharsets.US_ASCII);
    private static final int EXCHANGE = 1, ANNOTATION = 2, WS = 3, STATE = 4;
    private final Map<String, byte[]> state = new HashMap<>();
    private FileChannel ch;
    Path file;
    boolean temporary;
    private long end, nextId = 1;
    private final List<Exchange> all = new ArrayList<>();
    private final Map<Long, Exchange> byId = new HashMap<>();
    volatile Consumer<Exchange> onAdd = x -> { }, onChange = x -> { };

    static Store temp() throws IOException {
        Files.createDirectories(Settings.DIR);
        Path p = Files.createTempFile(Settings.DIR, "session-", ".weir");
        Store s = new Store(p);
        s.temporary = true;
        return s;
    }
    Store(Path p) throws IOException {
        file = p;
        ch = FileChannel.open(p, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE);
        try {
            if (ch.size() == 0) {
                write(0, ByteBuffer.wrap(MAGIC));
                end = MAGIC.length;
            } else {
                if (ch.size() < MAGIC.length || !Arrays.equals(read(0, MAGIC.length), MAGIC)) throw new IOException("Not a Weir project file");
                scan();
            }
        } catch (IOException | RuntimeException e) { ch.close(); throw e; }
    }

    private void scan() throws IOException {
        long pos = MAGIC.length, size = ch.size();
        while (pos + 9 <= size) {
            ByteBuffer h = ByteBuffer.wrap(read(pos, 9));
            int len = h.getInt(), type = h.get(), metaLen = h.getInt();
            if (len < 5 || metaLen < 0 || metaLen > len - 5 || pos + 4 + len > size) break; // interrupted last write
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(read(pos + 9, metaLen)));
            long payload = pos + 9 + metaLen;
            if (type == EXCHANGE) {
                Exchange x = new Exchange();
                x.id = in.readLong(); x.time = in.readLong(); x.respLen = in.readLong(); x.millis = in.readLong();
                x.port = in.readInt(); x.status = in.readInt();
                int f = in.readInt();
                x.tls = (f & 1) != 0; x.edited = (f & 2) != 0; x.truncated = (f & 4) != 0;
                x.reqLen = in.readInt(); x.origLen = in.readInt(); x.respStored = in.readInt();
                x.host = str(in); x.method = str(in); x.path = str(in); x.mime = str(in); x.error = str(in); x.note = str(in); x.source = str(in);
                x.protocol = in.available() > 0 ? str(in) : ""; // absent in 0.1 files
                x.offset = payload;
                all.add(x);
                byId.put(x.id, x);
                nextId = Math.max(nextId, x.id + 1);
            } else if (type == STATE) {
                state.put(str(in), read(payload, len - 5 - metaLen));
            } else {
                Exchange x = byId.get(in.readLong());
                if (x != null && type == ANNOTATION) { x.note = str(in); x.deleted = in.readBoolean(); x.colour = in.available() >= 4 ? in.readInt() : 0; }
                if (x != null && type == WS) x.ws.add(new long[]{payload, len - 5 - metaLen, in.readInt(), in.readInt(), in.readLong()});
            }
            pos += 4L + len;
        }
        end = pos;
        all.removeIf(x -> x.deleted);
    }

    private interface Meta { void write(DataOutputStream o) throws IOException; }

    private long append(int type, Meta m, byte[]... payload) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        m.write(new DataOutputStream(b));
        int n = 5 + b.size();
        for (byte[] p : payload) n = Math.addExact(n, p.length);
        ByteBuffer h = ByteBuffer.allocate(9 + b.size());
        h.putInt(n).put((byte) type).putInt(b.size()).put(b.toByteArray()).flip();
        long at = end + h.limit(), pos = at;
        for (byte[] p : payload) { write(pos, ByteBuffer.wrap(p)); pos += p.length; }
        write(end, h); // header last: a crash before this leaves an ignorable tail
        end = pos;
        return at;
    }

    void add(Exchange x, byte[] req, byte[] orig, byte[] resp) {
        byte[] none = new byte[0], o = orig == null ? none : orig, r = resp == null ? none : resp;
        synchronized (this) {
            x.id = nextId++;
            x.reqLen = req.length; x.origLen = o.length; x.respStored = r.length;
            x.edited = o.length > 0;
            try {
                x.offset = append(EXCHANGE, d -> {
                    d.writeLong(x.id); d.writeLong(x.time); d.writeLong(x.respLen); d.writeLong(x.millis);
                    d.writeInt(x.port); d.writeInt(x.status);
                    d.writeInt((x.tls ? 1 : 0) | (x.edited ? 2 : 0) | (x.truncated ? 4 : 0));
                    d.writeInt(x.reqLen); d.writeInt(x.origLen); d.writeInt(x.respStored);
                    for (String s : new String[]{x.host, x.method, x.path, x.mime, x.error, x.note, x.source, x.protocol}) str(d, s);
                }, req, o, r);
            } catch (IOException e) {
                Log.add("Could not write project file: " + e.getMessage());
                return;
            }
            all.add(x);
            byId.put(x.id, x);
        }
        onAdd.accept(x);
    }
    /** Small named settings that belong to the project, such as open tabs. The newest record wins. */
    synchronized byte[] state(String key) { return state.get(key); }
    synchronized void state(String key, byte[] v) {
        if (Arrays.equals(v, state.get(key))) return;
        state.put(key, v);
        try { append(STATE, d -> str(d, key), v); } catch (IOException e) { Log.add("Could not write project file: " + e.getMessage()); }
    }
    synchronized Exchange get(long id) { return byId.get(id); }
    void annotate(Exchange x, String note, boolean deleted) {
        synchronized (this) {
            x.note = note;
            x.deleted = deleted;
            if (deleted) all.remove(x);
            try { append(ANNOTATION, d -> { d.writeLong(x.id); str(d, note); d.writeBoolean(deleted); d.writeInt(x.colour); }); }
            catch (IOException e) { Log.add("Could not write project file: " + e.getMessage()); }
        }
        onChange.accept(x);
    }
    void addWs(Exchange x, boolean fromClient, int opcode, byte[] data) {
        long now = System.currentTimeMillis();
        synchronized (this) {
            try {
                long at = append(WS, d -> { d.writeLong(x.id); d.writeInt(fromClient ? 1 : 0); d.writeInt(opcode); d.writeLong(now); }, data);
                x.ws.add(new long[]{at, data.length, fromClient ? 1 : 0, opcode, now});
            } catch (IOException e) { Log.add("Could not write project file: " + e.getMessage()); }
        }
        onChange.accept(x);
    }

    synchronized List<Exchange> list() { return new ArrayList<>(all); }
    byte[] request(Exchange x) { return bytes(x.offset, x.reqLen); }
    byte[] original(Exchange x) { return bytes(x.offset + x.reqLen, x.origLen); }
    byte[] response(Exchange x) { return bytes(x.offset + x.reqLen + x.origLen, x.respStored); }
    synchronized byte[] bytes(long off, int len) {
        try { return read(off, len); }
        catch (IOException e) { Log.add("Could not read project file: " + e.getMessage()); return new byte[0]; }
    }

    synchronized void saveAs(Path target) throws IOException {
        if (Files.exists(target) && Files.isSameFile(target, file)) return;
        ch.force(true);
        Files.copy(file, target, StandardCopyOption.REPLACE_EXISTING);
        FileChannel n = FileChannel.open(target, StandardOpenOption.READ, StandardOpenOption.WRITE);
        ch.close();
        if (temporary) Files.deleteIfExists(file);
        ch = n;
        file = target;
        temporary = false;
    }
    @Override public synchronized void close() throws IOException {
        ch.close();
        if (temporary) Files.deleteIfExists(file);
    }

    private byte[] read(long off, int len) throws IOException {
        ByteBuffer b = ByteBuffer.allocate(len);
        while (b.hasRemaining()) {
            int n = ch.read(b, off + b.position());
            if (n < 0) throw new EOFException("Project file is incomplete");
        }
        return b.array();
    }
    private void write(long off, ByteBuffer b) throws IOException { while (b.hasRemaining()) off += ch.write(b, off); }
    private static void str(DataOutputStream d, String s) throws IOException {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        d.writeInt(b.length);
        d.write(b);
    }
    private static String str(DataInputStream d) throws IOException {
        int n = d.readInt();
        if (n < 0 || n > d.available()) throw new IOException("Project file is damaged");
        return new String(d.readNBytes(n), StandardCharsets.UTF_8);
    }
}
