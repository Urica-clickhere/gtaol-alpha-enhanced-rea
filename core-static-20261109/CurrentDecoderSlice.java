import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.app.decompiler.*;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.nio.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

/** Isolated static disassembly of one candidate from the current DLL. */
public class CurrentDecoderSlice {
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])), new HeadlessGhidraApplicationConfiguration());
        byte[] source = Files.readAllBytes(Path.of(args[1]));
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(source));
        if (!hash.equals("8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef")) throw new IOException("Current DLL changed");
        final int fileOffset = 22926092;
        final int byteCount = 8192;
        ByteBuffer headers = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        int pe = headers.getInt(0x3c);
        int count = Short.toUnsignedInt(headers.getShort(pe + 6));
        int optional = pe + 24;
        int table = optional + Short.toUnsignedInt(headers.getShort(pe + 20));
        long imageBase = headers.getLong(optional + 24);
        long entryValue = -1;
        for (int index = 0; index < count; index++) {
            int section = table + 40 * index;
            long rva = Integer.toUnsignedLong(headers.getInt(section + 12));
            long size = Integer.toUnsignedLong(headers.getInt(section + 16));
            long raw = Integer.toUnsignedLong(headers.getInt(section + 20));
            if (fileOffset >= raw && fileOffset + byteCount <= raw + size)
                entryValue = imageBase + rva + fileOffset - raw;
        }
        if (entryValue < 0) throw new IOException("Slice not contained in one raw section");
        Language language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
        CompilerSpec compiler = language.getCompilerSpecByID(new CompilerSpecID("windows"));
        Object consumer = new Object();
        ProgramDB program = new ProgramDB("Current DLL decoder slice", language, compiler, consumer);
        Path output = Path.of(args[2]);
        try {
            Address entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(entryValue);
            FlatProgramAPI api = new FlatProgramAPI(program, TaskMonitor.DUMMY);
            int transaction = program.startTransaction("Static candidate slice");
            Function function;
            try {
                program.setImageBase(program.getAddressFactory().getDefaultAddressSpace().getAddress(imageBase), true);
                var block = program.getMemory().createInitializedBlock("candidate_slice", entry,
                    new ByteArrayInputStream(source, fileOffset, byteCount), byteCount, TaskMonitor.DUMMY, false);
                block.setExecute(true);
                if (!api.disassemble(entry)) throw new IOException("Disassembly failed");
                function = api.createFunction(entry, "FUN_" + entry);
                if (function == null) throw new IOException("Function creation failed");
            } finally { program.endTransaction(transaction, true); }
            try (PrintWriter listing = new PrintWriter(Files.newBufferedWriter(output.resolve("current-decoder-body.txt")));
                 PrintWriter status = new PrintWriter(Files.newBufferedWriter(output.resolve("current-decoder-status.txt")))) {
                listing.println("Evidence-ID CORE9-CURRENT-DECODER-BODY");
                listing.println("Source SHA256 " + hash);
                listing.println("Isolated static 8192-byte slice. No whole-program analysis or caller context.");
                for (Instruction instruction : program.getListing().getInstructions(function.getBody(), true)) {
                    long offset = fileOffset + instruction.getAddress().getOffset() - entryValue;
                    listing.println(instruction.getAddress() + " file=" + offset + " bytes=" + HexFormat.of().formatHex(instruction.getBytes()) + " " + instruction);
                }
                status.println("Evidence-ID CORE9-CURRENT-DECODER");
                status.println("SHA256 " + hash);
                status.println("Entry " + entry);
                status.println("File offset " + fileOffset);
                status.println("Slice bytes " + byteCount);
                status.println("Function body bytes " + function.getBody().getNumAddresses());
                status.println("Defined instructions " + program.getListing().getNumInstructions());
                DecompInterface decompiler = new DecompInterface();
                try {
                    decompiler.openProgram(program);
                    var result = decompiler.decompileFunction(function, 30, TaskMonitor.DUMMY);
                    status.println("Decompile completed " + result.decompileCompleted());
                    status.println("Timed out " + result.isTimedOut());
                    status.println("Error " + result.getErrorMessage());
                    if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                        Files.writeString(output.resolve("current-decoder.c"), "/* Ghidra-generated pseudocode, original symbols unknown. SHA256 " + hash + "; VA " + entry + "; file offset " + fileOffset + "; isolated slice size 8192. */\n" + result.getDecompiledFunction().getC());
                    }
                    System.out.println("CURRENT_DECODER entry=" + entry + " instructions=" + program.getListing().getNumInstructions() + " completed=" + result.decompileCompleted());
                } finally { decompiler.dispose(); }
            }
        } finally { program.release(consumer); }
    }
}
