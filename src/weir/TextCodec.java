package weir;

import java.nio.ByteBuffer;
import java.nio.charset.*;

/** Lossless mapping between raw HTTP bytes and the \n-only text a Swing editor can hold. */
final class TextCodec {
    static final char CR = '\u240D';
    final String text;
    private final byte[] original;
    private final boolean utf8, bodyCrlf;

    TextCodec(byte[] data) {
        original = data;
        String s = strictUtf8(data);
        utf8 = s != null;
        if (s == null) s = new String(data, StandardCharsets.ISO_8859_1);
        int end = split(s);
        String head = s.substring(0, end).replace("\r\n", "\n").replace('\r', CR), body = s.substring(end);
        boolean crlf = body.contains("\r\n"), bareLf = false;
        for (int i = body.indexOf('\n'); i >= 0 && !bareLf; i = body.indexOf('\n', i + 1))
            bareLf = i == 0 || body.charAt(i - 1) != '\r';
        bodyCrlf = !bareLf && (crlf || head.toLowerCase().contains("content-type: multipart/"));
        if (bodyCrlf) body = body.replace("\r\n", "\n");
        text = head + body.replace('\r', CR);
    }
    private static int split(String s) {
        int a = s.indexOf("\r\n\r\n"), b = s.indexOf("\n\n");
        if (a < 0 && b < 0) return s.length();
        return a >= 0 && (b < 0 || a < b) ? a + 4 : b + 2;
    }
    static String strictUtf8(byte[] d) {
        try {
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(d)).toString();
        } catch (CharacterCodingException e) { return null; }
    }
    byte[] encode(String edited) {
        if (edited.equals(text)) return original;
        int i = edited.indexOf("\n\n");
        String head = i < 0 ? edited.stripTrailing() + "\n\n" : edited.substring(0, i + 2);
        String body = i < 0 ? "" : edited.substring(i + 2);
        String s = head.replace("\n", "\r\n") + (bodyCrlf ? body.replace("\n", "\r\n") : body);
        return toBytes(s.replace(CR, '\r'), utf8);
    }
    static byte[] toBytes(String s, boolean utf8) {
        if (utf8) return s.getBytes(StandardCharsets.UTF_8);
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream(s.length());
        s.codePoints().forEach(c -> {
            if (c < 256) o.write(c);
            else o.writeBytes(new String(Character.toChars(c)).getBytes(StandardCharsets.UTF_8));
        });
        return o.toByteArray();
    }
}
