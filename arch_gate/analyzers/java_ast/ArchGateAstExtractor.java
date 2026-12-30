import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import javax.lang.model.element.Modifier;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;

import com.sun.source.tree.AnnotationTree;
import com.sun.source.tree.ArrayTypeTree;
import com.sun.source.tree.AssignmentTree;
import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.ExpressionTree;
import com.sun.source.tree.IdentifierTree;
import com.sun.source.tree.ImportTree;
import com.sun.source.tree.LineMap;
import com.sun.source.tree.LiteralTree;
import com.sun.source.tree.MemberReferenceTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.ModifiersTree;
import com.sun.source.tree.NewArrayTree;
import com.sun.source.tree.NewClassTree;
import com.sun.source.tree.PackageTree;
import com.sun.source.tree.ParameterizedTypeTree;
import com.sun.source.tree.ParenthesizedTree;
import com.sun.source.tree.PrimitiveTypeTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.TryTree;
import com.sun.source.tree.TypeCastTree;
import com.sun.source.tree.VariableTree;
import com.sun.source.tree.WildcardTree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.Trees;

/**
 * Zero-build-dependency Java AST extractor powered by the JDK's built-in javac parser.
 * Reads a manifest file (one "M\t<path>" or "T\t<path>" entry per line) and prints a single JSON object.
 */
public class ArchGateAstExtractor {

    public static void main(String[] args) throws IOException {
        if (args.length != 1) {
            System.err.println("Usage: ArchGateAstExtractor <manifest-file>");
            System.exit(2);
        }

        List<String> paths = new ArrayList<>();
        Map<String, String> scopeByPath = new HashMap<>();
        try (BufferedReader reader = Files.newBufferedReader(Path.of(args[0]), StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isEmpty()) {
                    continue;
                }
                int tab = line.indexOf('\t');
                if (tab <= 0) {
                    continue;
                }
                String scope = line.substring(0, tab);
                String path = line.substring(tab + 1);
                String canonical = Path.of(path).toAbsolutePath().normalize().toString();
                if (!scopeByPath.containsKey(canonical)) {
                    scopeByPath.put(canonical, scope);
                    paths.add(canonical);
                }
            }
        }

        if (paths.isEmpty()) {
            System.out.println("{\"files\":[],\"parse_errors\":[]}");
            return;
        }

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            System.err.println("JDK compiler unavailable (ToolProvider.getSystemJavaCompiler() returned null)");
            System.exit(3);
        }

        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        List<FileFact> facts = new ArrayList<>();
        List<ParseErrorFact> parseErrors = new ArrayList<>();

        try (StandardJavaFileManager fm = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
            fm.setLocation(StandardLocation.CLASS_PATH, List.of());
            JavacTask task = (JavacTask) compiler.getTask(
                null,
                fm,
                diagnostics,
                List.of("-proc:none", "-implicit:none"),
                null,
                fm.getJavaFileObjectsFromStrings(paths)
            );
            Trees trees = Trees.instance(task);
            SourcePositions positions = trees.getSourcePositions();

            for (CompilationUnitTree unit : task.parse()) {
                String filePath = Path.of(unit.getSourceFile().toUri()).toAbsolutePath().normalize().toString();
                String scope = scopeByPath.getOrDefault(filePath, "M");
                String content = unit.getSourceFile().getCharContent(true).toString();
                FileFact fact = extractUnit(unit, filePath, scope, content, positions);
                facts.add(fact);
            }
        }

        for (Diagnostic<? extends JavaFileObject> d : diagnostics.getDiagnostics()) {
            if (d.getKind() == Diagnostic.Kind.ERROR) {
                String src = "unknown";
                if (d.getSource() != null) {
                    try {
                        src = Path.of(d.getSource().toUri()).toAbsolutePath().normalize().toString();
                    } catch (Exception ignored) {
                        src = d.getSource().getName();
                    }
                }
                int ln = (int) Math.max(1, d.getLineNumber());
                String msg = d.getMessage(Locale.ROOT);
                parseErrors.add(new ParseErrorFact(src, ln, msg == null ? "syntax error" : msg));
            }
        }

        StringBuilder sb = new StringBuilder(65536);
        sb.append("{\"files\":[");
        for (int i = 0; i < facts.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            facts.get(i).appendJson(sb);
        }
        sb.append("],\"parse_errors\":[");
        for (int i = 0; i < parseErrors.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            ParseErrorFact pe = parseErrors.get(i);
            sb.append("{\"path\":");
            appendJsonString(sb, pe.path);
            sb.append(",\"line\":").append(pe.line);
            sb.append(",\"message\":");
            appendJsonString(sb, pe.message);
            sb.append('}');
        }
        sb.append("]}");
        System.out.println(sb);
    }

    private static FileFact extractUnit(
        CompilationUnitTree unit,
        String filePath,
        String scope,
        String content,
        SourcePositions positions
    ) {
        LineMap lineMap = unit.getLineMap();
        String pkg = unit.getPackageName() == null ? "" : unit.getPackageName().toString();
        int lineCount = countLines(content);
        FileFact fact = new FileFact(filePath, scope, pkg, lineCount);

        Map<String, String> staticImportOwners = new HashMap<>();
        boolean hasWildcardStaticImport = false;
        for (ImportTree imp : unit.getImports()) {
            int ln = getLine(positions, unit, lineMap, imp);
            String target = imp.getQualifiedIdentifier().toString();
            String stmt = (imp.isStatic() ? "import static " : "import ") + target + ";";
            fact.imports.add(new ImportFact(target, imp.isStatic(), ln, stmt));
            if (imp.isStatic()) {
                if (target.endsWith(".*")) {
                    hasWildcardStaticImport = true;
                } else {
                    int lastDot = target.lastIndexOf('.');
                    if (lastDot > 0) {
                        String member = target.substring(lastDot + 1);
                        String prefix = target.substring(0, lastDot);
                        int ownerDot = prefix.lastIndexOf('.');
                        String owner = ownerDot >= 0 ? prefix.substring(ownerDot + 1) : prefix;
                        staticImportOwners.put(member, owner);
                    }
                }
            }
        }

        UnitScanner scanner = new UnitScanner(
            unit,
            content,
            positions,
            lineMap,
            fact,
            staticImportOwners,
            hasWildcardStaticImport
        );
        scanner.scan(unit, null);
        return fact;
    }

    private static int countLines(String content) {
        if (content.isEmpty()) {
            return 0;
        }
        int lines = 1;
        for (int i = 0; i < content.length(); i++) {
            if (content.charAt(i) == '\n') {
                lines++;
            }
        }
        if (content.endsWith("\n")) {
            lines--;
        }
        return lines;
    }

    private static int getLine(SourcePositions positions, CompilationUnitTree unit, LineMap lineMap, Tree node) {
        long pos = positions.getStartPosition(unit, node);
        if (pos < 0) {
            return 1;
        }
        return (int) lineMap.getLineNumber(pos);
    }

    private static String extractVisibility(ModifiersTree mods) {
        Set<Modifier> flags = mods.getFlags();
        if (flags.contains(Modifier.PUBLIC)) {
            return "public";
        }
        if (flags.contains(Modifier.PROTECTED)) {
            return "protected";
        }
        if (flags.contains(Modifier.PRIVATE)) {
            return "private";
        }
        return "package";
    }

    private static boolean hasAnnotation(ModifiersTree mods, String simpleName) {
        for (AnnotationTree ann : mods.getAnnotations()) {
            String name = ann.getAnnotationType().toString();
            if (name.equals(simpleName) || name.endsWith("." + simpleName)) {
                return true;
            }
        }
        return false;
    }

    private static String mapTypeKind(Tree.Kind kind) {
        String name = kind.name();
        if (name.equals("INTERFACE")) {
            return "interface";
        }
        if (name.equals("ENUM")) {
            return "enum";
        }
        if (name.equals("RECORD")) {
            return "record";
        }
        if (name.equals("ANNOTATION_TYPE")) {
            return "annotation";
        }
        return "class";
    }

    private static boolean isSimpleQualifiedName(String s) {
        if (s == null || s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!Character.isJavaIdentifierPart(c) && c != '.') {
                return false;
            }
        }
        return true;
    }

    private static String extractSimpleTypeName(ExpressionTree expr) {
        return extractSimpleTypeNameFromTree(expr);
    }

    private static String extractSimpleTypeNameFromTree(Tree expr) {
        if (expr == null) {
            return "";
        }
        Tree cur = expr;
        while (cur instanceof ParameterizedTypeTree) {
            cur = ((ParameterizedTypeTree) cur).getType();
        }
        if (cur instanceof ArrayTypeTree) {
            return extractSimpleTypeNameFromTree(((ArrayTypeTree) cur).getType());
        }
        if (cur instanceof PrimitiveTypeTree) {
            return cur.toString();
        }
        if (cur instanceof IdentifierTree) {
            return ((IdentifierTree) cur).getName().toString();
        }
        if (cur instanceof MemberSelectTree) {
            return ((MemberSelectTree) cur).getIdentifier().toString();
        }
        String raw = cur.toString();
        int lt = raw.indexOf('<');
        if (lt >= 0) {
            raw = raw.substring(0, lt);
        }
        int br = raw.indexOf('[');
        if (br >= 0) {
            raw = raw.substring(0, br);
        }
        int dot = raw.lastIndexOf('.');
        return dot >= 0 ? raw.substring(dot + 1) : raw;
    }

    private static String extractTypeWithArray(Tree expr) {
        if (expr == null) {
            return "";
        }
        if (expr instanceof ArrayTypeTree) {
            String elem = extractTypeWithArray(((ArrayTypeTree) expr).getType());
            return elem.isEmpty() ? "" : elem + "[]";
        }
        return extractSimpleTypeNameFromTree(expr);
    }

    private static void collectTypeNames(Tree tree, Set<String> out) {
        if (tree == null) {
            return;
        }
        if (tree instanceof ParameterizedTypeTree) {
            ParameterizedTypeTree pt = (ParameterizedTypeTree) tree;
            collectTypeNames(pt.getType(), out);
            for (Tree arg : pt.getTypeArguments()) {
                collectTypeNames(arg, out);
            }
            return;
        }
        if (tree instanceof ArrayTypeTree) {
            collectTypeNames(((ArrayTypeTree) tree).getType(), out);
            return;
        }
        if (tree instanceof WildcardTree) {
            collectTypeNames(((WildcardTree) tree).getBound(), out);
            return;
        }
        if (tree instanceof IdentifierTree) {
            String name = ((IdentifierTree) tree).getName().toString();
            if (!name.isEmpty() && Character.isUpperCase(name.charAt(0))) {
                out.add(name);
            }
            return;
        }
        if (tree instanceof MemberSelectTree) {
            String id = ((MemberSelectTree) tree).getIdentifier().toString();
            if (!id.isEmpty() && Character.isUpperCase(id.charAt(0))) {
                String full = tree.toString();
                if (isSimpleQualifiedName(full)) {
                    // Preserve full dotted FQN (e.g. java.util.Date vs demo.internal.Date)
                    out.add(full);
                } else {
                    out.add(id);
                }
            }
            return;
        }
        String simple = extractSimpleTypeNameFromTree(tree);
        if (!simple.isEmpty() && Character.isUpperCase(simple.charAt(0))) {
            out.add(simple);
        }
    }

    private static boolean isCloseMethodName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.equals("close")
            || lower.equals("shutdown")
            || lower.equals("shutdownnow")
            || lower.equals("release")
            || lower.equals("dispose")
            || lower.equals("disconnect")
            || lower.equals("stop");
    }

    private static boolean isCloseUtilityName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.contains("close")
            || lower.contains("release")
            || lower.contains("shutdown")
            || lower.contains("cleanup")
            || lower.contains("dispose");
    }

    private static final class UnitScanner extends TreePathScanner<Void, Void> {
        private final CompilationUnitTree unit;
        private final String content;
        private final SourcePositions positions;
        private final LineMap lineMap;
        private final FileFact fact;
        private final Map<String, String> staticImportOwners;
        private final boolean hasWildcardStaticImport;
        private final Deque<String> classStack = new ArrayDeque<>();
        private final Deque<String> kindStack = new ArrayDeque<>();
        private final Deque<String> extendsStack = new ArrayDeque<>();
        private final Deque<Map<String, String>> varScopes = new ArrayDeque<>();
        private final Deque<Set<String>> shadowedNames = new ArrayDeque<>();
        private final Deque<Map<String, String>> fieldAliases = new ArrayDeque<>();
        private final Map<String, TypeDeclFact> topTypeMap = new HashMap<>();
        private final Map<String, Set<String>> classFieldNames = new HashMap<>();
        private final Map<String, Map<String, Set<String>>> methodClosedFields = new HashMap<>();
        private final Map<String, Map<String, Set<String>>> methodThisCalls = new HashMap<>();
        private String activeMethodOwner = "";
        private String activeMethodName = "";
        private TypeDeclFact activeCloseOwner = null;
        private int methodDepth = 0;

        private static final Set<String> MUTATOR_METHODS = Set.of(
            "add", "addAll", "addFirst", "addLast", "clear", "compute", "computeIfAbsent",
            "computeIfPresent", "merge", "offer", "offerFirst", "offerLast", "poll", "pollFirst",
            "pollLast", "pop", "push", "put", "putAll", "putIfAbsent", "remove", "removeAll",
            "removeFirst", "removeIf", "removeLast", "replace", "replaceAll", "retainAll",
            "set", "sort", "append", "delete", "insert", "reverse", "incrementAndGet",
            "decrementAndGet", "getAndIncrement", "getAndDecrement", "getAndSet", "compareAndSet",
            "setTime"
        );

        UnitScanner(
            CompilationUnitTree unit,
            String content,
            SourcePositions positions,
            LineMap lineMap,
            FileFact fact,
            Map<String, String> staticImportOwners,
            boolean hasWildcardStaticImport
        ) {
            this.unit = unit;
            this.content = content;
            this.positions = positions;
            this.lineMap = lineMap;
            this.fact = fact;
            this.staticImportOwners = staticImportOwners;
            this.hasWildcardStaticImport = hasWildcardStaticImport;
        }

        private String lookupVarType(String name) {
            for (Map<String, String> scope : varScopes) {
                String t = scope.get(name);
                if (t != null && !t.isEmpty()) {
                    return t;
                }
            }
            return "";
        }

        private boolean isShadowedByLocalOrParam(String name) {
            for (Set<String> s : shadowedNames) {
                if (s.contains(name)) {
                    return true;
                }
            }
            return false;
        }

        private String lookupFieldAlias(String name) {
            for (Map<String, String> aliases : fieldAliases) {
                String f = aliases.get(name);
                if (f != null && !f.isEmpty()) {
                    return f;
                }
            }
            return "";
        }

        /**
         * Resolves an expression to an owning class field name, respecting parameter/local shadowing
         * and 1-hop/transitive local variable aliases (`List<String> copy = items;`).
         */
        private String resolveFieldTarget(ExpressionTree expr, String ownerCls) {
            if (expr == null || ownerCls.isEmpty()) {
                return "";
            }
            Set<String> ownFields = classFieldNames.get(ownerCls);
            if (ownFields == null || ownFields.isEmpty()) {
                return "";
            }
            while (expr instanceof ParenthesizedTree) {
                expr = ((ParenthesizedTree) expr).getExpression();
            }
            if (expr instanceof MemberSelectTree) {
                MemberSelectTree ms = (MemberSelectTree) expr;
                if (ms.getExpression() instanceof IdentifierTree
                    && ((IdentifierTree) ms.getExpression()).getName().toString().equals("this")) {
                    String f = ms.getIdentifier().toString();
                    return ownFields.contains(f) ? f : "";
                }
                return "";
            }
            if (expr instanceof IdentifierTree) {
                String name = ((IdentifierTree) expr).getName().toString();
                String aliased = lookupFieldAlias(name);
                if (!aliased.isEmpty()) {
                    return aliased;
                }
                if (isShadowedByLocalOrParam(name)) {
                    return "";
                }
                return ownFields.contains(name) ? name : "";
            }
            return "";
        }

        private void recordClosedField(String fieldName) {
            if (fieldName.isEmpty() || activeMethodOwner.isEmpty() || activeMethodName.isEmpty()) {
                return;
            }
            methodClosedFields
                .computeIfAbsent(activeMethodOwner, k -> new HashMap<>())
                .computeIfAbsent(activeMethodName, k -> new HashSet<>())
                .add(fieldName);
        }

        private String inferExprType(ExpressionTree expr) {
            if (expr == null) {
                return "";
            }
            while (expr instanceof ParenthesizedTree) {
                expr = ((ParenthesizedTree) expr).getExpression();
            }
            if (expr instanceof LiteralTree) {
                switch (expr.getKind()) {
                    case INT_LITERAL:
                        return "int";
                    case LONG_LITERAL:
                        return "long";
                    case FLOAT_LITERAL:
                        return "float";
                    case DOUBLE_LITERAL:
                        return "double";
                    case BOOLEAN_LITERAL:
                        return "boolean";
                    case CHAR_LITERAL:
                        return "char";
                    case STRING_LITERAL:
                        return "String";
                    case NULL_LITERAL:
                        return "null";
                    default:
                        return "";
                }
            }
            if (expr instanceof NewClassTree) {
                return extractSimpleTypeName(((NewClassTree) expr).getIdentifier());
            }
            if (expr instanceof NewArrayTree) {
                Tree elemType = ((NewArrayTree) expr).getType();
                if (elemType != null) {
                    String base = extractTypeWithArray(elemType);
                    int dims = Math.max(1, ((NewArrayTree) expr).getDimensions().size());
                    if (((NewArrayTree) expr).getDimensions().isEmpty()) {
                        dims = 1;
                    }
                    StringBuilder sb = new StringBuilder(base);
                    for (int i = 0; i < dims; i++) {
                        sb.append("[]");
                    }
                    return sb.toString();
                }
                return "";
            }
            if (expr instanceof TypeCastTree) {
                return extractTypeWithArray(((TypeCastTree) expr).getType());
            }
            if (expr instanceof IdentifierTree) {
                String name = ((IdentifierTree) expr).getName().toString();
                if (name.equals("this") && !classStack.isEmpty()) {
                    return classStack.peek();
                }
                if (name.equals("super") && !extendsStack.isEmpty()) {
                    return extendsStack.peek();
                }
                String vt = lookupVarType(name);
                if (!vt.isEmpty()) {
                    return vt;
                }
                if (!name.isEmpty() && Character.isUpperCase(name.charAt(0))) {
                    return name;
                }
                return "";
            }
            if (expr instanceof MemberSelectTree) {
                MemberSelectTree ms = (MemberSelectTree) expr;
                String id = ms.getIdentifier().toString();
                if (ms.getExpression() instanceof IdentifierTree
                    && ((IdentifierTree) ms.getExpression()).getName().toString().equals("this")) {
                    return lookupVarType(id);
                }
                if (!id.isEmpty() && Character.isUpperCase(id.charAt(0))) {
                    String full = ms.toString();
                    return isSimpleQualifiedName(full) ? full : id;
                }
            }
            return "";
        }

        @Override
        public Void visitPackage(PackageTree node, Void p) {
            return null;
        }

        @Override
        public Void visitImport(ImportTree node, Void p) {
            return null;
        }

        @Override
        public Void visitClass(ClassTree node, Void p) {
            String simpleName = node.getSimpleName().toString();
            boolean isAnonymous = simpleName.isEmpty();
            Map<String, String> classVarScope = new HashMap<>();
            for (Tree member : node.getMembers()) {
                if (member instanceof VariableTree) {
                    VariableTree vt = (VariableTree) member;
                    if (vt.getType() != null) {
                        String ft = extractTypeWithArray(vt.getType());
                        if (!ft.isEmpty()) {
                            classVarScope.put(vt.getName().toString(), ft);
                        }
                    }
                }
            }
            varScopes.push(classVarScope);

            if (!isAnonymous) {
                if (classStack.isEmpty()) {
                    classFieldNames.put(simpleName, new HashSet<>(classVarScope.keySet()));
                }
                int ln = getLine(positions, unit, lineMap, node);
                String kind = mapTypeKind(node.getKind());
                String vis = extractVisibility(node.getModifiers());
                boolean isAbstract = node.getModifiers().getFlags().contains(Modifier.ABSTRACT);
                boolean isFunctional = hasAnnotation(node.getModifiers(), "FunctionalInterface");

                List<String> supers = new ArrayList<>();
                Tree ext = node.getExtendsClause();
                String extSimple = "";
                if (ext != null) {
                    extSimple = extractSimpleTypeNameFromTree(ext);
                    if (!extSimple.isEmpty()) {
                        supers.add(extSimple);
                    }
                }
                for (Tree impl : node.getImplementsClause()) {
                    String implSimple = extractSimpleTypeNameFromTree(impl);
                    if (!implSimple.isEmpty()) {
                        supers.add(implSimple);
                        fact.implementedTypes.add(implSimple);
                    }
                }
                if (!extSimple.isEmpty() && !kind.equals("interface")) {
                    fact.implementedTypes.add(extSimple);
                }

                if (classStack.isEmpty()) {
                    TypeDeclFact decl = new TypeDeclFact("", simpleName, kind, vis, isAbstract, isFunctional, supers, ln);
                    fact.topTypes.add(decl);
                    topTypeMap.put(simpleName, decl);
                } else {
                    String owner = classStack.peek();
                    if (vis.equals("package") && "interface".equals(kindStack.peek())) {
                        vis = "public";
                    }
                    fact.nestedTypes.add(new TypeDeclFact(owner, simpleName, kind, vis, isAbstract, isFunctional, supers, ln));
                }
                classStack.push(simpleName);
                kindStack.push(kind);
                extendsStack.push(extSimple);
            }
            try {
                return super.visitClass(node, p);
            } finally {
                if (!isAnonymous) {
                    if (classStack.size() == 1) {
                        TypeDeclFact decl = topTypeMap.get(simpleName);
                        if (decl != null && decl.hasCloseMethod) {
                            // Transitive closure over same-class helper methods invoked from close()
                            Map<String, Set<String>> closedByMethod = methodClosedFields.getOrDefault(simpleName, Map.of());
                            Map<String, Set<String>> callsByMethod = methodThisCalls.getOrDefault(simpleName, Map.of());
                            Set<String> visitedMethods = new HashSet<>();
                            Deque<String> queue = new ArrayDeque<>();
                            queue.add("close");
                            while (!queue.isEmpty()) {
                                String m = queue.poll();
                                if (!visitedMethods.add(m)) {
                                    continue;
                                }
                                Set<String> closed = closedByMethod.get(m);
                                if (closed != null) {
                                    decl.closedFields.addAll(closed);
                                }
                                Set<String> callees = callsByMethod.get(m);
                                if (callees != null) {
                                    queue.addAll(callees);
                                }
                            }
                        }
                    }
                    classStack.pop();
                    kindStack.pop();
                    extendsStack.pop();
                }
                varScopes.pop();
            }
        }

        @Override
        public Void visitVariable(VariableTree node, Void p) {
            if (methodDepth > 0 && !varScopes.isEmpty()) {
                String varName = node.getName().toString();
                String vt = node.getType() != null ? extractTypeWithArray(node.getType()) : "";
                if (vt.isEmpty() || vt.equals("var")) {
                    vt = inferExprType(node.getInitializer());
                }
                if (!vt.isEmpty()) {
                    varScopes.peek().put(varName, vt);
                }
                // Check field alias BEFORE marking varName as shadowed in this method scope
                String ownerCls = classStack.isEmpty() ? "" : classStack.peek();
                String aliasedField = resolveFieldTarget(node.getInitializer(), ownerCls);
                if (!shadowedNames.isEmpty()) {
                    shadowedNames.peek().add(varName);
                }
                if (!fieldAliases.isEmpty()) {
                    if (!aliasedField.isEmpty()) {
                        fieldAliases.peek().put(varName, aliasedField);
                    } else {
                        fieldAliases.peek().remove(varName);
                    }
                }
            }

            if (methodDepth == 0 && classStack.size() == 1) {
                String owner = classStack.peek();
                String ownerKind = kindStack.peek();
                long start = positions.getStartPosition(unit, node);
                long end = positions.getEndPosition(unit, node);
                boolean isEnumConst = "enum".equals(ownerKind) && node.getType() != null
                    && extractSimpleTypeNameFromTree(node.getType()).equals(owner)
                    && node.getModifiers().getFlags().contains(Modifier.STATIC)
                    && node.getModifiers().getFlags().contains(Modifier.FINAL);
                boolean isRecordComponent = "record".equals(ownerKind)
                    && !node.getModifiers().getFlags().contains(Modifier.STATIC);
                if (start >= 0 && end > start && !isEnumConst && !isRecordComponent && node.getType() != null) {
                    Set<Modifier> flags = node.getModifiers().getFlags();
                    String vis = extractVisibility(node.getModifiers());
                    boolean isStatic = flags.contains(Modifier.STATIC) || "interface".equals(ownerKind);
                    boolean isFinal = flags.contains(Modifier.FINAL) || "interface".equals(ownerKind);
                    String typeName = extractTypeWithArray(node.getType());
                    if (isFinal && node.getInitializer() instanceof NewClassTree) {
                        String initType = extractSimpleTypeName(((NewClassTree) node.getInitializer()).getIdentifier());
                        if (!initType.isEmpty()) {
                            typeName = typeName + "=" + initType;
                        }
                    }
                    int ln = getLine(positions, unit, lineMap, node);
                    fact.fields.add(
                        new FieldFact(
                            owner,
                            node.getName().toString(),
                            typeName,
                            vis,
                            isStatic,
                            isFinal,
                            ln
                        )
                    );
                }
            }
            return super.visitVariable(node, p);
        }

        @Override
        public Void visitAssignment(AssignmentTree node, Void p) {
            if (methodDepth > 0 && !fieldAliases.isEmpty() && node.getVariable() instanceof IdentifierTree) {
                String lhs = ((IdentifierTree) node.getVariable()).getName().toString();
                if (isShadowedByLocalOrParam(lhs)) {
                    String ownerCls = classStack.isEmpty() ? "" : classStack.peek();
                    String aliased = resolveFieldTarget(node.getExpression(), ownerCls);
                    if (!aliased.isEmpty()) {
                        fieldAliases.peek().put(lhs, aliased);
                    } else {
                        fieldAliases.peek().remove(lhs);
                    }
                }
            }
            return super.visitAssignment(node, p);
        }

        @Override
        public Void visitTry(TryTree node, Void p) {
            if (methodDepth > 0 && !classStack.isEmpty()) {
                String ownerCls = classStack.peek();
                for (Tree res : node.getResources()) {
                    if (res instanceof VariableTree) {
                        String f = resolveFieldTarget(((VariableTree) res).getInitializer(), ownerCls);
                        if (!f.isEmpty()) {
                            recordClosedField(f);
                        }
                    } else if (res instanceof ExpressionTree) {
                        String f = resolveFieldTarget((ExpressionTree) res, ownerCls);
                        if (!f.isEmpty()) {
                            recordClosedField(f);
                        }
                    }
                }
            }
            return super.visitTry(node, p);
        }

        @Override
        public Void visitMethod(MethodTree node, Void p) {
            TypeDeclFact prevCloseOwner = activeCloseOwner;
            String prevMethodOwner = activeMethodOwner;
            String prevMethodName = activeMethodName;
            Map<String, String> methodScope = new HashMap<>();
            Set<String> methodShadowed = new HashSet<>();
            Map<String, String> methodAliases = new HashMap<>();

            List<? extends VariableTree> params = node.getParameters();
            List<String> paramSigTypes = new ArrayList<>();
            for (VariableTree vt : params) {
                String pname = vt.getName().toString();
                String pt = vt.getType() != null ? extractTypeWithArray(vt.getType()) : "";
                paramSigTypes.add(pt);
                if (!pt.isEmpty()) {
                    methodScope.put(pname, pt);
                }
                methodShadowed.add(pname);
            }
            varScopes.push(methodScope);
            shadowedNames.push(methodShadowed);
            fieldAliases.push(methodAliases);

            boolean isCloseMethod = false;
            TypeDeclFact closeOwnerCandidate = null;
            if (classStack.size() == 1) {
                String owner = classStack.peek();
                String ownerKind = kindStack.peek();
                String name = node.getName().toString();
                activeMethodOwner = owner;
                activeMethodName = name;
                boolean isCtor = name.equals("<init>");
                String vis = extractVisibility(node.getModifiers());
                Set<Modifier> flags = node.getModifiers().getFlags();
                if (vis.equals("package") && "interface".equals(ownerKind)) {
                    vis = "public";
                }
                boolean isStatic = flags.contains(Modifier.STATIC);
                boolean isAbstract = flags.contains(Modifier.ABSTRACT) || node.getBody() == null;
                boolean hasOverride = hasAnnotation(node.getModifiers(), "Override");
                int arity = params.size();
                boolean isVarArgs = false;
                if (!params.isEmpty()) {
                    VariableTree last = params.get(params.size() - 1);
                    long start = positions.getStartPosition(unit, last);
                    long end = positions.getEndPosition(unit, last);
                    if (start >= 0 && end > start && end <= content.length()) {
                        isVarArgs = content.substring((int) start, (int) end).contains("...");
                    }
                }
                int ln = getLine(positions, unit, lineMap, node);
                long mStart = positions.getStartPosition(unit, node);
                long mEnd = positions.getEndPosition(unit, node);
                if (mStart >= 0 && mEnd > mStart) {
                    if (!isCtor && name.equals("close") && arity == 0 && !isAbstract) {
                        TypeDeclFact ownerDecl = topTypeMap.get(owner);
                        if (ownerDecl != null) {
                            ownerDecl.hasCloseMethod = true;
                            isCloseMethod = true;
                            closeOwnerCandidate = ownerDecl;
                        }
                    }

                    Set<String> retTypes = new LinkedHashSet<>();
                    String primaryRetType = "";
                    if (!isCtor && node.getReturnType() != null) {
                        collectTypeNames(node.getReturnType(), retTypes);
                        primaryRetType = extractSimpleTypeNameFromTree(node.getReturnType());
                    }
                    Set<String> paramTypes = new LinkedHashSet<>();
                    for (VariableTree vt : params) {
                        collectTypeNames(vt.getType(), paramTypes);
                    }
                    Set<String> thrownTypes = new LinkedHashSet<>();
                    for (ExpressionTree th : node.getThrows()) {
                        collectTypeNames(th, thrownTypes);
                    }

                    fact.methods.add(
                        new MethodFact(
                            owner,
                            isCtor ? owner : name,
                            isCtor,
                            vis,
                            isStatic,
                            isAbstract,
                            hasOverride,
                            arity,
                            isVarArgs,
                            primaryRetType,
                            paramSigTypes,
                            new ArrayList<>(retTypes),
                            new ArrayList<>(paramTypes),
                            new ArrayList<>(thrownTypes),
                            ln
                        )
                    );
                }
            }
            methodDepth++;
            try {
                if (isCloseMethod && node.getBody() != null) {
                    scan(node.getModifiers(), p);
                    scan(node.getReturnType(), p);
                    scan(node.getTypeParameters(), p);
                    scan(node.getParameters(), p);
                    scan(node.getThrows(), p);
                    activeCloseOwner = closeOwnerCandidate;
                    scan(node.getBody(), p);
                    return null;
                }
                return super.visitMethod(node, p);
            } finally {
                methodDepth--;
                activeCloseOwner = prevCloseOwner;
                activeMethodOwner = prevMethodOwner;
                activeMethodName = prevMethodName;
                varScopes.pop();
                shadowedNames.pop();
                fieldAliases.pop();
            }
        }

        @Override
        public Void visitNewClass(NewClassTree node, Void p) {
            String target = extractSimpleTypeName(node.getIdentifier());
            if (!target.isEmpty()) {
                int arity = node.getArguments().size();
                fact.recordCtorCall(target, arity);
                if (node.getClassBody() != null) {
                    fact.implementedTypes.add(target);
                }
            }
            return super.visitNewClass(node, p);
        }

        @Override
        public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
            if (activeCloseOwner != null) {
                activeCloseOwner.closeHasCalls = true;
            }
            ExpressionTree select = node.getMethodSelect();
            List<? extends ExpressionTree> args = node.getArguments();
            int arity = args.size();
            StringBuilder argSig = new StringBuilder();
            for (int i = 0; i < arity; i++) {
                if (i > 0) argSig.append(',');
                argSig.append(inferExprType(args.get(i)));
            }

            String ownerCls = classStack.isEmpty() ? "" : classStack.peek();

            if (select instanceof IdentifierTree) {
                String name = ((IdentifierTree) select).getName().toString();
                if (!activeMethodOwner.isEmpty() && !activeMethodName.isEmpty()
                    && !name.equals("this") && !name.equals("super")) {
                    methodThisCalls
                        .computeIfAbsent(activeMethodOwner, k -> new HashMap<>())
                        .computeIfAbsent(activeMethodName, k -> new HashSet<>())
                        .add(name);
                }
                if (isCloseUtilityName(name) && !ownerCls.isEmpty()) {
                    for (ExpressionTree arg : args) {
                        String f = resolveFieldTarget(arg, ownerCls);
                        if (!f.isEmpty()) {
                            recordClosedField(f);
                        }
                    }
                }
                if (name.equals("this")) {
                    if (!classStack.isEmpty()) {
                        fact.recordThisCall(classStack.peek(), arity);
                    }
                } else if (name.equals("super")) {
                    if (!extendsStack.isEmpty() && !extendsStack.peek().isEmpty()) {
                        fact.recordCtorCall(extendsStack.peek(), arity);
                    }
                } else {
                    String receiver = staticImportOwners.getOrDefault(name, "");
                    if (receiver.isEmpty() && !hasWildcardStaticImport && !classStack.isEmpty()) {
                        receiver = classStack.peek();
                    }
                    fact.recordCallSite(name, receiver, arity, argSig.toString());
                }
            } else if (select instanceof MemberSelectTree) {
                MemberSelectTree ms = (MemberSelectTree) select;
                String name = ms.getIdentifier().toString();
                ExpressionTree recvExpr = ms.getExpression();

                if (!activeMethodOwner.isEmpty() && !activeMethodName.isEmpty()
                    && recvExpr instanceof IdentifierTree
                    && ((IdentifierTree) recvExpr).getName().toString().equals("this")) {
                    methodThisCalls
                        .computeIfAbsent(activeMethodOwner, k -> new HashMap<>())
                        .computeIfAbsent(activeMethodName, k -> new HashSet<>())
                        .add(name);
                }

                // Exact resource release detection (respects shadowing & local aliases)
                if (!ownerCls.isEmpty()) {
                    if (isCloseMethodName(name)) {
                        String closedTarget = resolveFieldTarget(recvExpr, ownerCls);
                        if (!closedTarget.isEmpty()) {
                            recordClosedField(closedTarget);
                        }
                    } else if (isCloseUtilityName(name)) {
                        for (ExpressionTree arg : args) {
                            String closedTarget = resolveFieldTarget(arg, ownerCls);
                            if (!closedTarget.isEmpty()) {
                                recordClosedField(closedTarget);
                            }
                        }
                    }
                }

                // Scoped field mutation detection (respects param/local shadowing AND local aliases!)
                if (MUTATOR_METHODS.contains(name) && !ownerCls.isEmpty() && !activeMethodName.equals("<init>")) {
                    String fieldTarget = resolveFieldTarget(recvExpr, ownerCls);
                    if (!fieldTarget.isEmpty()) {
                        fact.mutatedFields.add(ownerCls + "." + fieldTarget);
                    }
                }

                String receiver = inferExprType(recvExpr);
                fact.recordCallSite(name, receiver, arity, argSig.toString());
            }
            return super.visitMethodInvocation(node, p);
        }

        @Override
        public Void visitMemberReference(MemberReferenceTree node, Void p) {
            if (node.getMode() == MemberReferenceTree.ReferenceMode.NEW) {
                String target = extractSimpleTypeName(node.getQualifierExpression());
                if (!target.isEmpty()) {
                    fact.ctorRefs.add(target);
                }
            } else {
                String qual = inferExprType(node.getQualifierExpression());
                fact.methodRefs.add(qual + "::" + node.getName().toString());
            }
            return super.visitMemberReference(node, p);
        }

        @Override
        public Void visitIdentifier(IdentifierTree node, Void p) {
            String name = node.getName().toString();
            if (activeCloseOwner != null && !name.isEmpty()) {
                activeCloseOwner.closeRefs.add(name);
            }
            if (!name.isEmpty() && Character.isUpperCase(name.charAt(0))) {
                int ln = getLine(positions, unit, lineMap, node);
                fact.typeRefs.putIfAbsent(name, ln);
            }
            return super.visitIdentifier(node, p);
        }

        @Override
        public Void visitMemberSelect(MemberSelectTree node, Void p) {
            String id = node.getIdentifier().toString();
            if (activeCloseOwner != null && !id.isEmpty()) {
                activeCloseOwner.closeRefs.add(id);
            }
            if (!id.isEmpty() && Character.isUpperCase(id.charAt(0))) {
                int ln = getLine(positions, unit, lineMap, node);
                fact.typeRefs.putIfAbsent(id, ln);
                String full = node.toString();
                if (full.indexOf('.') > 0 && isSimpleQualifiedName(full)) {
                    fact.qualifiedRefs.putIfAbsent(full, ln);
                }
            }
            return super.visitMemberSelect(node, p);
        }
    }

    private static final class ParseErrorFact {
        final String path;
        final int line;
        final String message;

        ParseErrorFact(String path, int line, String message) {
            this.path = path;
            this.line = line;
            this.message = message;
        }
    }

    private static final class ImportFact {
        final String target;
        final boolean isStatic;
        final int line;
        final String statement;

        ImportFact(String target, boolean isStatic, int line, String statement) {
            this.target = target;
            this.isStatic = isStatic;
            this.line = line;
            this.statement = statement;
        }
    }

    private static final class TypeDeclFact {
        final String owner;
        final String name;
        final String kind;
        final String visibility;
        final boolean isAbstract;
        final boolean isFunctional;
        final List<String> supertypes;
        final int line;
        boolean hasCloseMethod = false;
        boolean closeHasCalls = false;
        final Set<String> closeRefs = new LinkedHashSet<>();
        final Set<String> closedFields = new LinkedHashSet<>();

        TypeDeclFact(
            String owner,
            String name,
            String kind,
            String visibility,
            boolean isAbstract,
            boolean isFunctional,
            List<String> supertypes,
            int line
        ) {
            this.owner = owner;
            this.name = name;
            this.kind = kind;
            this.visibility = visibility;
            this.isAbstract = isAbstract;
            this.isFunctional = isFunctional;
            this.supertypes = supertypes;
            this.line = line;
        }
    }

    private static final class FieldFact {
        final String owner;
        final String name;
        final String typeName;
        final String visibility;
        final boolean isStatic;
        final boolean isFinal;
        final int line;

        FieldFact(
            String owner,
            String name,
            String typeName,
            String visibility,
            boolean isStatic,
            boolean isFinal,
            int line
        ) {
            this.owner = owner;
            this.name = name;
            this.typeName = typeName;
            this.visibility = visibility;
            this.isStatic = isStatic;
            this.isFinal = isFinal;
            this.line = line;
        }
    }

    private static final class MethodFact {
        final String owner;
        final String name;
        final boolean isConstructor;
        final String visibility;
        final boolean isStatic;
        final boolean isAbstract;
        final boolean hasOverride;
        final int arity;
        final boolean isVarArgs;
        final String primaryRetType;
        final List<String> paramSigTypes;
        final List<String> returnTypes;
        final List<String> paramTypes;
        final List<String> thrownTypes;
        final int line;

        MethodFact(
            String owner,
            String name,
            boolean isConstructor,
            String visibility,
            boolean isStatic,
            boolean isAbstract,
            boolean hasOverride,
            int arity,
            boolean isVarArgs,
            String primaryRetType,
            List<String> paramSigTypes,
            List<String> returnTypes,
            List<String> paramTypes,
            List<String> thrownTypes,
            int line
        ) {
            this.owner = owner;
            this.name = name;
            this.isConstructor = isConstructor;
            this.visibility = visibility;
            this.isStatic = isStatic;
            this.isAbstract = isAbstract;
            this.hasOverride = hasOverride;
            this.arity = arity;
            this.isVarArgs = isVarArgs;
            this.primaryRetType = primaryRetType;
            this.paramSigTypes = paramSigTypes;
            this.returnTypes = returnTypes;
            this.paramTypes = paramTypes;
            this.thrownTypes = thrownTypes;
            this.line = line;
        }
    }

    private static final class FileFact {
        final String path;
        final String scope;
        final String pkg;
        final int lineCount;
        final List<ImportFact> imports = new ArrayList<>();
        final List<TypeDeclFact> topTypes = new ArrayList<>();
        final List<TypeDeclFact> nestedTypes = new ArrayList<>();
        final List<FieldFact> fields = new ArrayList<>();
        final List<MethodFact> methods = new ArrayList<>();
        final Map<String, Map<Integer, Integer>> ctorCalls = new HashMap<>();
        final Map<String, Map<Integer, Integer>> thisCalls = new HashMap<>();
        final Map<String, Map<String, Integer>> callSites = new HashMap<>();
        final Set<String> ctorRefs = new HashSet<>();
        final Set<String> methodRefs = new HashSet<>();
        final Set<String> implementedTypes = new HashSet<>();
        final Set<String> mutatedFields = new HashSet<>();
        final Map<String, Integer> typeRefs = new LinkedHashMap<>();
        final Map<String, Integer> qualifiedRefs = new LinkedHashMap<>();

        FileFact(String path, String scope, String pkg, int lineCount) {
            this.path = path;
            this.scope = scope;
            this.pkg = pkg;
            this.lineCount = lineCount;
        }

        void recordCtorCall(String typeName, int arity) {
            ctorCalls.computeIfAbsent(typeName, k -> new HashMap<>()).merge(arity, 1, Integer::sum);
        }

        void recordThisCall(String owner, int arity) {
            thisCalls.computeIfAbsent(owner, k -> new HashMap<>()).merge(arity, 1, Integer::sum);
        }

        void recordCallSite(String name, String receiver, int arity, String argTypesCsv) {
            String key = receiver + "|" + arity + "|" + argTypesCsv;
            callSites.computeIfAbsent(name, k -> new HashMap<>()).merge(key, 1, Integer::sum);
        }

        void appendJson(StringBuilder sb) {
            sb.append("{\"path\":");
            appendJsonString(sb, path);
            sb.append(",\"scope\":");
            appendJsonString(sb, scope);
            sb.append(",\"pkg\":");
            appendJsonString(sb, pkg);
            sb.append(",\"lines\":").append(lineCount);

            sb.append(",\"imports\":[");
            for (int i = 0; i < imports.size(); i++) {
                if (i > 0) sb.append(',');
                ImportFact f = imports.get(i);
                sb.append("{\"target\":");
                appendJsonString(sb, f.target);
                sb.append(",\"static\":").append(f.isStatic);
                sb.append(",\"line\":").append(f.line);
                sb.append(",\"stmt\":");
                appendJsonString(sb, f.statement);
                sb.append('}');
            }
            sb.append(']');

            sb.append(",\"top_types\":");
            appendTypeDecls(sb, topTypes);
            sb.append(",\"nested_types\":");
            appendTypeDecls(sb, nestedTypes);

            sb.append(",\"fields\":[");
            for (int i = 0; i < fields.size(); i++) {
                if (i > 0) sb.append(',');
                FieldFact fl = fields.get(i);
                sb.append("{\"owner\":");
                appendJsonString(sb, fl.owner);
                sb.append(",\"name\":");
                appendJsonString(sb, fl.name);
                sb.append(",\"type\":");
                appendJsonString(sb, fl.typeName);
                sb.append(",\"vis\":");
                appendJsonString(sb, fl.visibility);
                sb.append(",\"static\":").append(fl.isStatic);
                sb.append(",\"final\":").append(fl.isFinal);
                sb.append(",\"line\":").append(fl.line);
                sb.append('}');
            }
            sb.append(']');

            sb.append(",\"methods\":[");
            for (int i = 0; i < methods.size(); i++) {
                if (i > 0) sb.append(',');
                MethodFact m = methods.get(i);
                sb.append("{\"owner\":");
                appendJsonString(sb, m.owner);
                sb.append(",\"name\":");
                appendJsonString(sb, m.name);
                sb.append(",\"ctor\":").append(m.isConstructor);
                sb.append(",\"vis\":");
                appendJsonString(sb, m.visibility);
                sb.append(",\"static\":").append(m.isStatic);
                sb.append(",\"abstract\":").append(m.isAbstract);
                sb.append(",\"override\":").append(m.hasOverride);
                sb.append(",\"arity\":").append(m.arity);
                sb.append(",\"varargs\":").append(m.isVarArgs);
                sb.append(",\"ret_type\":");
                appendJsonString(sb, m.primaryRetType);
                sb.append(",\"param_sig_types\":");
                appendStringList(sb, m.paramSigTypes);
                sb.append(",\"ret_types\":");
                appendStringList(sb, m.returnTypes);
                sb.append(",\"param_types\":");
                appendStringList(sb, m.paramTypes);
                sb.append(",\"thrown_types\":");
                appendStringList(sb, m.thrownTypes);
                sb.append(",\"line\":").append(m.line);
                sb.append('}');
            }
            sb.append(']');

            sb.append(",\"ctor_calls\":");
            appendArityMap(sb, ctorCalls);
            sb.append(",\"this_calls\":");
            appendArityMap(sb, thisCalls);
            sb.append(",\"call_sites\":");
            appendStringMapOfInt(sb, callSites);

            sb.append(",\"ctor_refs\":");
            appendStringSet(sb, ctorRefs);
            sb.append(",\"method_refs\":");
            appendStringSet(sb, methodRefs);
            sb.append(",\"implemented_types\":");
            appendStringSet(sb, implementedTypes);
            sb.append(",\"mutated_fields\":");
            appendStringSet(sb, mutatedFields);

            sb.append(",\"type_refs\":");
            appendStringIntMap(sb, typeRefs);
            sb.append(",\"qualified_refs\":");
            appendStringIntMap(sb, qualifiedRefs);
            sb.append('}');
        }
    }

    private static void appendTypeDecls(StringBuilder sb, List<TypeDeclFact> decls) {
        sb.append('[');
        for (int i = 0; i < decls.size(); i++) {
            if (i > 0) sb.append(',');
            TypeDeclFact d = decls.get(i);
            sb.append("{\"owner\":");
            appendJsonString(sb, d.owner);
            sb.append(",\"name\":");
            appendJsonString(sb, d.name);
            sb.append(",\"kind\":");
            appendJsonString(sb, d.kind);
            sb.append(",\"vis\":");
            appendJsonString(sb, d.visibility);
            sb.append(",\"abstract\":").append(d.isAbstract);
            sb.append(",\"functional\":").append(d.isFunctional);
            sb.append(",\"has_close\":").append(d.hasCloseMethod);
            sb.append(",\"close_has_calls\":").append(d.closeHasCalls);
            sb.append(",\"close_refs\":");
            appendStringSet(sb, d.closeRefs);
            sb.append(",\"closed_fields\":");
            appendStringSet(sb, d.closedFields);
            sb.append(",\"supertypes\":");
            appendStringList(sb, d.supertypes);
            sb.append(",\"line\":").append(d.line);
            sb.append('}');
        }
        sb.append(']');
    }

    private static void appendArityMap(StringBuilder sb, Map<String, Map<Integer, Integer>> map) {
        sb.append('{');
        boolean firstOuter = true;
        for (Map.Entry<String, Map<Integer, Integer>> e : map.entrySet()) {
            if (!firstOuter) sb.append(',');
            firstOuter = false;
            appendJsonString(sb, e.getKey());
            sb.append(":{");
            boolean firstInner = true;
            for (Map.Entry<Integer, Integer> ae : e.getValue().entrySet()) {
                if (!firstInner) sb.append(',');
                firstInner = false;
                sb.append('"').append(ae.getKey()).append("\":").append(ae.getValue());
            }
            sb.append('}');
        }
        sb.append('}');
    }

    private static void appendStringMapOfInt(StringBuilder sb, Map<String, Map<String, Integer>> map) {
        sb.append('{');
        boolean firstOuter = true;
        for (Map.Entry<String, Map<String, Integer>> e : map.entrySet()) {
            if (!firstOuter) sb.append(',');
            firstOuter = false;
            appendJsonString(sb, e.getKey());
            sb.append(":{");
            boolean firstInner = true;
            for (Map.Entry<String, Integer> ae : e.getValue().entrySet()) {
                if (!firstInner) sb.append(',');
                firstInner = false;
                appendJsonString(sb, ae.getKey());
                sb.append(':').append(ae.getValue());
            }
            sb.append('}');
        }
        sb.append('}');
    }

    private static void appendStringList(StringBuilder sb, List<String> list) {
        sb.append('[');
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(',');
            appendJsonString(sb, list.get(i));
        }
        sb.append(']');
    }

    private static void appendStringSet(StringBuilder sb, Set<String> set) {
        sb.append('[');
        boolean first = true;
        for (String s : set) {
            if (!first) sb.append(',');
            first = false;
            appendJsonString(sb, s);
        }
        sb.append(']');
    }

    private static void appendStringIntMap(StringBuilder sb, Map<String, Integer> map) {
        sb.append('{');
        boolean first = true;
        for (Map.Entry<String, Integer> e : map.entrySet()) {
            if (!first) sb.append(',');
            first = false;
            appendJsonString(sb, e.getKey());
            sb.append(':').append(e.getValue());
        }
        sb.append('}');
    }

    private static void appendJsonString(StringBuilder sb, String value) {
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\b':
                    sb.append("\\b");
                    break;
                case '\f':
                    sb.append("\\f");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
    }
}
