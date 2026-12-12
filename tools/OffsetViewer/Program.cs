using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

var gameDirectory = args.Length > 0
    ? args[0]
    : Environment.CurrentDirectory;

Console.OutputEncoding = Encoding.UTF8;
Console.WriteLine("Aniimo Offset Viewer");
Console.WriteLine("====================");
Console.WriteLine();
Console.WriteLine($"Search directory: {Path.GetFullPath(gameDirectory)}");

if (!Directory.Exists(gameDirectory))
{
    Console.Error.WriteLine("The selected directory does not exist.");
    return 2;
}

var peFiles = Directory
    .EnumerateFiles(gameDirectory, "*", SearchOption.AllDirectories)
    .Where(path => Path.GetExtension(path).Equals(".dll", StringComparison.OrdinalIgnoreCase)
        || Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase))
    .ToArray();

var metadataFiles = Directory
    .EnumerateFiles(gameDirectory, "*global-metadata*", SearchOption.AllDirectories)
    .ToArray();

var dumpFiles = Directory
    .EnumerateFiles(gameDirectory, "*", SearchOption.AllDirectories)
    .Where(path => Path.GetFileName(path).Equals("dump.cs", StringComparison.OrdinalIgnoreCase)
        || Path.GetFileName(path).Equals("il2cpp_dump.json", StringComparison.OrdinalIgnoreCase)
        || Path.GetExtension(path).Equals(".offsets", StringComparison.OrdinalIgnoreCase))
    .ToArray();

foreach (var file in peFiles)
{
    Console.WriteLine();
    Console.WriteLine($"PE: {Path.GetRelativePath(gameDirectory, file)}");
    Console.WriteLine($"  SHA256: {Sha256(file)}");
    Console.WriteLine($"  Size:   {new FileInfo(file).Length:N0} bytes");

    if (!TryReadPeInfo(file, out var peInfo))
    {
        Console.WriteLine("  Status: Not a valid PE file");
        continue;
    }

    Console.WriteLine($"  Machine: 0x{peInfo.Machine:X4}");
    Console.WriteLine($"  Sections: {peInfo.SectionCount}");

    var exports = ReadExportNames(file);
    if (exports.Count > 0)
    {
        Console.WriteLine("  Exports:");
        foreach (var export in exports)
            Console.WriteLine($"    {export}");
    }
}

foreach (var file in metadataFiles)
{
    Console.WriteLine();
    Console.WriteLine($"Metadata: {Path.GetRelativePath(gameDirectory, file)}");
    Console.WriteLine($"  SHA256: {Sha256(file)}");
    using var stream = File.OpenRead(file);
    var header = new byte[16];
    stream.ReadExactly(header);

    var magic = (uint)header[0]
        | ((uint)header[1] << 8)
        | ((uint)header[2] << 16)
        | ((uint)header[3] << 24);

    if (magic == 0xAF1BB1FA)
    {
        Console.WriteLine("  Status: Standard IL2CPP metadata header detected");
    }
    else
    {
        Console.WriteLine("  Status: Not standard IL2CPP metadata");
        Console.WriteLine("  Header: " + Convert.ToHexString(header).ToLowerInvariant());
        Console.WriteLine("  Result: The file may be encrypted or packed.");
    }
}

var offsets = new Dictionary<string, OffsetRecord>(StringComparer.OrdinalIgnoreCase);
foreach (var file in dumpFiles)
{
    Console.WriteLine();
    Console.WriteLine($"Offset source: {Path.GetRelativePath(gameDirectory, file)}");

    foreach (var record in ParseOffsets(file))
    {
        if (!offsets.TryGetValue(record.Name, out var existing)
            || record.Offset < existing.Offset)
        {
            offsets[record.Name] = record;
        }
    }
}

Console.WriteLine();
Console.WriteLine("Detected offsets");
Console.WriteLine("----------------");

if (offsets.Count == 0)
{
    Console.WriteLine("No readable offsets found.");
    Console.WriteLine("Place a dump.cs, il2cpp_dump.json or *.offsets file in the search directory.");
    return 0;
}

foreach (var record in offsets.Values.OrderBy(record => record.Name, StringComparer.OrdinalIgnoreCase))
{
    Console.WriteLine($"{record.Name} = 0x{record.Offset:X}");
}

Console.WriteLine();
Console.WriteLine($"Total: {offsets.Count}");
return 0;

static string Sha256(string path)
{
    using var sha = System.Security.Cryptography.SHA256.Create();
    using var stream = File.OpenRead(path);
    return Convert.ToHexString(sha.ComputeHash(stream)).ToLowerInvariant();
}

static bool TryReadPeInfo(string path, out PeInfo peInfo)
{
    peInfo = default;
    using var stream = File.OpenRead(path);
    Span<byte> buffer = stackalloc byte[128];
    if (stream.Read(buffer) != buffer.Length)
        return false;

    if (buffer[0] != 'M' || buffer[1] != 'Z')
        return false;

    var peOffset = ReadUInt32(buffer, 0x3C);
    stream.Position = peOffset;
    Span<byte> peHeader = stackalloc byte[24];
    if (stream.Read(peHeader) != peHeader.Length)
        return false;

    if (peHeader[0] != 'P' || peHeader[1] != 'E' || peHeader[2] != 0 || peHeader[3] != 0)
        return false;

    var machine = ReadUInt16(peHeader, 4);
    var sectionCount = ReadUInt16(peHeader, 6);
    peInfo = new PeInfo(machine, sectionCount);
    return true;
}

static List<string> ReadExportNames(string path)
{
    var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    var data = File.ReadAllBytes(path);
    var strings = new[] { "ProbeStart", "ProbeStop", "ProbeDirectory", "ProbeObservations" };

    foreach (var name in strings)
    {
        var bytes = Encoding.ASCII.GetBytes(name);
        if (data.AsSpan().IndexOf(bytes) >= 0)
            result.Add(name);
    }

    return result.OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToList();
}

static IEnumerable<OffsetRecord> ParseOffsets(string path)
{
    var extension = Path.GetExtension(path);
    if (extension.Equals(".offsets", StringComparison.OrdinalIgnoreCase))
    {
        foreach (var line in File.ReadLines(path))
        {
            var match = Regex.Match(line.Trim(), @"^([^=]+?)\s*=\s*(0x)?([0-9A-Fa-f]+)\s*$");
            if (!match.Success)
                continue;

            var name = match.Groups[1].Value.Trim();
            if (long.TryParse(match.Groups[3].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var offset))
                yield return new OffsetRecord(name, offset);
        }
        yield break;
    }

    if (Path.GetFileName(path).Equals("il2cpp_dump.json", StringComparison.OrdinalIgnoreCase))
    {
        var text = File.ReadAllText(path);
        foreach (Match match in Regex.Matches(text,
                     @"""(?:name|fieldName|offsetName)""\s*:\s*""([^""]+)""[\s\S]*?""(?:offset|address)""\s*:\s*(?:""0x)?([0-9A-Fa-f]+)""?",
                     RegexOptions.IgnoreCase))
        {
            if (long.TryParse(match.Groups[2].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var offset))
                yield return new OffsetRecord(match.Groups[1].Value, offset);
        }
        yield break;
    }

    foreach (var line in File.ReadLines(path))
    {
        var match = Regex.Match(line,
            @"(?:public|private|protected|internal|static)\s+.*?\s+([A-Za-z_][A-Za-z0-9_]*)\s*;\s*(?://.*)?(?:0x)?([0-9A-Fa-f]{2,})",
            RegexOptions.IgnoreCase);
        if (!match.Success)
        {
            match = Regex.Match(line, @"(?:[Oo]ffset|[Aa]ddress)[^0x]*(0x[0-9A-Fa-f]+)", RegexOptions.IgnoreCase);
            if (!match.Success)
                continue;
        }

        var name = match.Groups.Count > 2 && match.Groups[1].Success
            ? match.Groups[1].Value
            : Path.GetFileNameWithoutExtension(path);

        var value = match.Groups.Count > 2
            ? match.Groups[2].Value
            : match.Groups[1].Value;

        if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            value = value[2..];

        if (long.TryParse(value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var offset))
            yield return new OffsetRecord(name, offset);
    }
}

static ushort ReadUInt16(Span<byte> data, int offset)
{
    return (ushort)(data[offset] | (data[offset + 1] << 8));
}

static uint ReadUInt32(Span<byte> data, int offset)
{
    return (uint)(data[offset]
        | (data[offset + 1] << 8)
        | (data[offset + 2] << 16)
        | (data[offset + 3] << 24));
}

readonly record struct PeInfo(ushort Machine, ushort SectionCount);

readonly record struct OffsetRecord(string Name, long Offset);
