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
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

/** Bounded static analysis of exception-table neighbors in an isolated ProgramDB. */
public class DecoderCallTargets {
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])), new HeadlessGhidraApplicationConfiguration());
        byte[] source = Files.readAllBytes(Path.of(args[1]));
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(source));
        if (!hash.equals("8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef")) throw new IOException("Sample changed");
        int raw = 22926092;
        long mapped = 0x184a38b0cL;
        Language language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
        Object consumer = new Object();
        ProgramDB program = new ProgramDB("Decoder neighbors static slice", language, language.getCompilerSpecByID(new CompilerSpecID("windows")), consumer);
        Path output = Path.of(args[2]);
        try {
            var space = program.getAddressFactory().getDefaultAddressSpace();
            FlatProgramAPI api = new FlatProgramAPI(program, TaskMonitor.DUMMY);
            int transaction = program.startTransaction("Define bounded static slice");
            try {
                program.setImageBase(space.getAddress(0x180000000L), true);
                for (long candidate : new long[]{0x184893b68L, 0x184f35d0cL, 0x184eb0881L}) {
                    int candidateOffset = Math.toIntExact(raw + candidate - mapped);
                    var block = program.getMemory().createInitializedBlock("slice_" + Long.toHexString(candidate), space.getAddress(candidate-512),
                        new ByteArrayInputStream(source, candidateOffset-512, 2048), 2048, TaskMonitor.DUMMY, false);
                    block.setExecute(true);
                }
            } finally { program.endTransaction(transaction, true); }
            try (PrintWriter status = new PrintWriter(Files.newBufferedWriter(output.resolve("call-target-status.txt")))) {
                status.println("Evidence-ID CORE10-CALL-TARGETS\nSHA256 " + hash);
                status.println("Candidates are rel32 destinations immediately preceding decoded names. Whole-program reachability unknown.");
                for (long candidate : new long[]{0x184893b68L, 0x184f35d0cL, 0x184eb0881L}) {
                    Address entry = space.getAddress(candidate);
                    transaction = program.startTransaction("Analyze one candidate");
                    Function function;
                    try {
                        api.disassemble(entry);
                        function = api.createFunction(entry, "FUN_" + entry);
                    } finally { program.endTransaction(transaction, true); }
                    if (function == null) { status.println(entry + " function creation failed"); continue; }
                    int count = 0;
                    try (PrintWriter listing = new PrintWriter(Files.newBufferedWriter(output.resolve(entry + "-body.txt")))) {
                        listing.println("Evidence-ID CORE10-BODY-" + entry + "\nSHA256 " + hash);
                        for (Instruction instruction : program.getListing().getInstructions(function.getBody(), true)) {
                            count++;
                            long offset = raw + instruction.getAddress().getOffset() - mapped;
                            listing.println(instruction.getAddress() + " file=" + offset + " bytes=" + HexFormat.of().formatHex(instruction.getBytes()) + " " + instruction);
                        }
                    }
                    DecompInterface decompiler = new DecompInterface();
                    try {
                        decompiler.openProgram(program);
                        var result = decompiler.decompileFunction(function, 20, TaskMonitor.DUMMY);
                        status.println(entry + " raw=" + (raw+candidate-mapped) + " body=" + function.getBody().getNumAddresses() + " instructions=" + count + " completed=" + result.decompileCompleted() + " error=" + result.getErrorMessage());
                        if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                            Files.writeString(output.resolve(entry + ".c"), "/* Ghidra pseudocode. CORE10-CALL-TARGETS. Source " + hash + "; entry " + entry + "; file offset " + (raw+candidate-mapped) + ". Caller context unknown. */\n" + result.getDecompiledFunction().getC());
                        }
                    } finally { decompiler.dispose(); }
                }
            }
        } finally { program.release(consumer); }
    }
}


