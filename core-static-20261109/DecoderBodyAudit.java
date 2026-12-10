import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.base.project.GhidraProject;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;
import ghidra.app.decompiler.*;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.nio.file.*;
import java.util.*;

/** Export existing decoder body and incoming references, without re-analysis. */
public class DecoderBodyAudit {
    private static Program program;
    private static String csv(Object value) { return "\"" + String.valueOf(value).replace("\"", "\"\"") + "\""; }
    private static String offset(Address address) {
        var source = program.getMemory().getAddressSourceInfo(address);
        return source == null || source.getFileOffset() < 0 ? "" : Long.toString(source.getFileOffset());
    }
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])), new HeadlessGhidraApplicationConfiguration());
        GhidraProject project = GhidraProject.openProject(args[1], "大V", true);
        program = project.openProgram("/", "Alpha_Enhanced.dll", true);
        Path output = Path.of(args[2]);
        try {
            if (!"5d9de092fc9b482c138fcfffd7406db3270f905ed7d293627a27d096bef27903".equals(program.getExecutableSHA256()))
                throw new IOException("Unexpected source digest");
            Address entry = program.getAddressFactory().getAddress("1846b059c");
            Function function = program.getFunctionManager().getFunctionAt(entry);
            if (function == null) throw new IOException("Decoder function missing");
            Set<Function> incomingFunctions = new LinkedHashSet<>();
            int externalReferences = 0;
            try (PrintWriter listing = new PrintWriter(Files.newBufferedWriter(output.resolve("decoder-body.txt")));
                 PrintWriter ranges = new PrintWriter(Files.newBufferedWriter(output.resolve("decoder-ranges.csv")));
                 PrintWriter refs = new PrintWriter(Files.newBufferedWriter(output.resolve("decoder-incoming.csv")));
                 PrintWriter flow = new PrintWriter(Files.newBufferedWriter(output.resolve("decoder-flow.csv")))) {
                listing.println("Evidence-ID CORE9-DECODER-BODY");
                listing.println("SHA256 " + program.getExecutableSHA256());
                listing.println("Original name " + function.getName());
                listing.println("Signature " + function.getSignature());
                ranges.println("start,end_inclusive,file_offset,bytes");
                refs.println("target,target_file_offset,from,from_file_offset,type,owner,instruction");
                flow.println("site,file_offset,target,type");
                for (AddressRange range : function.getBody().getAddressRanges(true))
                    ranges.println(range.getMinAddress() + "," + range.getMaxAddress() + "," + offset(range.getMinAddress()) + "," + range.getLength());
                for (Instruction instruction : program.getListing().getInstructions(function.getBody(), true)) {
                    Address address = instruction.getAddress();
                    listing.println(address + " file=" + offset(address) + " bytes=" + HexFormat.of().formatHex(instruction.getBytes()) + " " + instruction);
                    for (Address target : instruction.getFlows())
                        flow.println(address + "," + offset(address) + "," + target + "," + instruction.getFlowType());
                }
                for (Address address : function.getBody().getAddresses(true)) {
                    for (Reference reference : program.getReferenceManager().getReferencesTo(address)) {
                        if (function.getBody().contains(reference.getFromAddress())) continue;
                        externalReferences++;
                        Function owner = program.getFunctionManager().getFunctionContaining(reference.getFromAddress());
                        Instruction instruction = program.getListing().getInstructionAt(reference.getFromAddress());
                        refs.println(address + "," + offset(address) + "," + reference.getFromAddress() + "," + offset(reference.getFromAddress()) + "," +
                            reference.getReferenceType() + "," + csv(owner == null ? "" : owner.getEntryPoint()) + "," + csv(instruction == null ? "" : instruction));
                        if (instruction != null && owner != null) incomingFunctions.add(owner);
                    }
                }
            }
            DecompInterface decompiler = new DecompInterface();
            try (PrintWriter status = new PrintWriter(Files.newBufferedWriter(output.resolve("decoder-status.txt")))) {
                status.println("Evidence-ID CORE9-DECODER-XREFS");
                status.println("External incoming references " + externalReferences);
                status.println("Instruction-backed owner functions " + incomingFunctions.size());
                decompiler.openProgram(program);
                for (Function caller : incomingFunctions) {
                    var result = decompiler.decompileFunction(caller, 20, TaskMonitor.DUMMY);
                    status.println(caller.getEntryPoint() + " " + caller.getName() + " complete=" + result.decompileCompleted() + " " + result.getErrorMessage());
                    if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                        Files.writeString(output.resolve("caller-" + caller.getEntryPoint() + ".c"),
                            "/* Ghidra pseudocode. SHA256 " + program.getExecutableSHA256() + " VA " + caller.getEntryPoint() + " file offset " + offset(caller.getEntryPoint()) + " */\n" + result.getDecompiledFunction().getC());
                    }
                }
            } finally { decompiler.dispose(); }
            System.out.println("DECODER_BODY_COMPLETE externalRefs=" + externalReferences + " callerFunctions=" + incomingFunctions.size());
        } finally { project.close(program); project.close(); }
    }
}
