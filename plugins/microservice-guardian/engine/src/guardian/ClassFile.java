package guardian;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Minimal, dependency-free reader for compiled .class files (JVMS chapter 4): the class name, its superclass and
 * interfaces, methods and fields with descriptors and access flags, and deprecation (the Deprecated attribute or
 * {@code @Deprecated(forRemoval = true)}). Bytecode is never executed and code attributes are skipped.
 */
final class ClassFile {
    static final int ACC_PUBLIC = 0x0001, ACC_PRIVATE = 0x0002, ACC_PROTECTED = 0x0004, ACC_STATIC = 0x0008,
            ACC_SYNTHETIC = 0x1000, ACC_BRIDGE = 0x0040, ACC_INTERFACE = 0x0200;

    record Member(String name, String descriptor, int access, boolean deprecated, boolean forRemoval) {
        boolean isPrivate() { return (access & ACC_PRIVATE) != 0; }
        boolean isSynthetic() { return (access & (ACC_SYNTHETIC | ACC_BRIDGE)) != 0; }
    }

    record Info(String name, String superName, List<String> interfaces, int access, int major, boolean deprecated, boolean forRemoval,
                List<Member> methods, List<Member> fields) {
        boolean isInterface() { return (access & ACC_INTERFACE) != 0; }
        String dotted() { return name.replace('/', '.').replace('$', '.'); }
    }

    private ClassFile() {}

    static Info parse(byte[] bytes) throws IOException {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes));
        if (in.readInt() != 0xCAFEBABE) throw new IOException("not a class file");
        in.readUnsignedShort();
        int major = in.readUnsignedShort();
        int count = in.readUnsignedShort();
        Object[] pool = new Object[count];
        int[] classIndex = new int[count];
        for (int i = 1; i < count; i++) {
            int tag = in.readUnsignedByte();
            switch (tag) {
                case 1: pool[i] = in.readUTF(); break;                      // Utf8
                case 3: pool[i] = Integer.valueOf(in.readInt()); break;     // Integer (also boolean annotation values)
                case 4: in.readInt(); break;                                // Float
                case 5: case 6: in.readLong(); i++; break;                  // Long, Double take two slots
                case 7: classIndex[i] = in.readUnsignedShort(); break;      // Class
                case 8: case 16: case 19: case 20: in.readUnsignedShort(); break; // String, MethodType, Module, Package
                case 9: case 10: case 11: case 12: case 17: case 18: in.readInt(); break; // refs, NameAndType, (Invoke)Dynamic
                case 15: in.readUnsignedByte(); in.readUnsignedShort(); break; // MethodHandle
                default: throw new IOException("bad constant pool tag " + tag);
            }
        }
        int access = in.readUnsignedShort();
        String name = className(pool, classIndex, in.readUnsignedShort());
        int superIdx = in.readUnsignedShort();
        String superName = superIdx == 0 ? null : className(pool, classIndex, superIdx);
        int ni = in.readUnsignedShort();
        List<String> interfaces = new ArrayList<>(ni);
        for (int i = 0; i < ni; i++) interfaces.add(className(pool, classIndex, in.readUnsignedShort()));
        List<Member> fields = members(in, pool);
        List<Member> methods = members(in, pool);
        boolean[] dep = attributes(in, pool);
        return new Info(name, superName, interfaces, access, major, dep[0], dep[1], methods, fields);
    }

    private static String className(Object[] pool, int[] classIndex, int idx) throws IOException {
        if (idx <= 0 || idx >= pool.length || classIndex[idx] <= 0 || classIndex[idx] >= pool.length || !(pool[classIndex[idx]] instanceof String)) throw new IOException("bad class reference");
        return (String) pool[classIndex[idx]];
    }

    private static String utf(Object[] pool, int idx) throws IOException {
        if (idx <= 0 || idx >= pool.length || !(pool[idx] instanceof String)) throw new IOException("bad utf8 reference");
        return (String) pool[idx];
    }

    private static List<Member> members(DataInputStream in, Object[] pool) throws IOException {
        int n = in.readUnsignedShort();
        List<Member> r = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            int access = in.readUnsignedShort();
            String name = utf(pool, in.readUnsignedShort());
            String desc = utf(pool, in.readUnsignedShort());
            boolean[] dep = attributes(in, pool);
            r.add(new Member(name, desc, access, dep[0], dep[1]));
        }
        return r;
    }

    /** Reads an attribute table; returns {deprecated, forRemoval}. */
    private static boolean[] attributes(DataInputStream in, Object[] pool) throws IOException {
        boolean deprecated = false, forRemoval = false;
        int n = in.readUnsignedShort();
        for (int i = 0; i < n; i++) {
            String an = utf(pool, in.readUnsignedShort());
            int len = in.readInt();
            if (len < 0) throw new IOException("bad attribute length");
            byte[] data = in.readNBytes(len);
            if (data.length != len) throw new IOException("truncated attribute");
            if (an.equals("Deprecated")) deprecated = true;
            else if (an.equals("RuntimeVisibleAnnotations")) {
                int r = deprecatedAnnotation(data, pool);
                if (r > 0) deprecated = true;
                if (r == 2) forRemoval = true;
            }
        }
        return new boolean[] {deprecated, forRemoval};
    }

    /** 0: no @Deprecated, 1: @Deprecated, 2: @Deprecated(forRemoval = true). */
    private static int deprecatedAnnotation(byte[] data, Object[] pool) throws IOException {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(data));
        int n = in.readUnsignedShort();
        int result = 0;
        for (int i = 0; i < n; i++) {
            String type = utf(pool, in.readUnsignedShort());
            int pairs = in.readUnsignedShort();
            boolean dep = type.equals("Ljava/lang/Deprecated;");
            if (dep) result = Math.max(result, 1);
            for (int p = 0; p < pairs; p++) {
                String key = utf(pool, in.readUnsignedShort());
                int tag = in.readUnsignedByte();
                if (dep && key.equals("forRemoval") && tag == 'Z') {
                    int idx = in.readUnsignedShort();
                    if (idx > 0 && idx < pool.length && pool[idx] instanceof Integer && (Integer) pool[idx] != 0) result = 2;
                } else skipValue(in, tag);
            }
        }
        return result;
    }

    private static void skipValue(DataInputStream in, int tag) throws IOException {
        switch (tag) {
            case 'B': case 'C': case 'D': case 'F': case 'I': case 'J': case 'S': case 'Z': case 's': case 'c': in.readUnsignedShort(); break;
            case 'e': in.readUnsignedShort(); in.readUnsignedShort(); break;
            case '@': {
                in.readUnsignedShort();
                int pairs = in.readUnsignedShort();
                for (int p = 0; p < pairs; p++) { in.readUnsignedShort(); skipValue(in, in.readUnsignedByte()); }
                break;
            }
            case '[': {
                int k = in.readUnsignedShort();
                for (int j = 0; j < k; j++) skipValue(in, in.readUnsignedByte());
                break;
            }
            default: throw new IOException("bad annotation value tag " + (char) tag);
        }
    }

    /** Human-readable parameter list of a method descriptor: (Ljava/lang/String;I)V -> (String, int). */
    static String params(String descriptor) {
        List<String> out = new ArrayList<>();
        int i = 1;
        while (i < descriptor.length() && descriptor.charAt(i) != ')') {
            int dims = 0;
            while (descriptor.charAt(i) == '[') { dims++; i++; }
            String t;
            char c = descriptor.charAt(i);
            if (c == 'L') {
                int e = descriptor.indexOf(';', i);
                String full = descriptor.substring(i + 1, e);
                t = full.substring(full.lastIndexOf('/') + 1).replace('$', '.');
                i = e + 1;
            } else {
                t = switch (c) { case 'B' -> "byte"; case 'C' -> "char"; case 'D' -> "double"; case 'F' -> "float"; case 'I' -> "int";
                    case 'J' -> "long"; case 'S' -> "short"; case 'Z' -> "boolean"; default -> "?"; };
                i++;
            }
            out.add(t + "[]".repeat(dims));
        }
        return "(" + String.join(", ", out) + ")";
    }
}
