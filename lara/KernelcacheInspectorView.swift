//
//  KernelcacheInspectorView.swift
//  lara
//
//  Local, read-only Mach-O inspection for a user-selected kernelcache.
//  This view does not load, execute, patch, or use the kernelcache for KRW.
//

import SwiftUI
import UniformTypeIdentifiers
import CryptoKit
import Foundation
import Darwin

private struct KernelcacheReport: Sendable, Identifiable {
    let id = UUID()
    let fileName: String
    let deviceMachine: String
    let installedOS: String
    let installedBuild: String
    let fileSize: UInt64
    let sha256: String
    let architecture: String
    let cpuType: String
    let cpuSubtype: String
    let fileType: String
    let uuid: String?
    let minimumOS: String?
    let buildVersion: String?
    let loadCommandCount: UInt32
    let segments: [String]
    let filesetEntries: [String]
    let codeSignatureSize: UInt64?

    var formattedFileSize: String {
        ByteCountFormatter.string(
            fromByteCount: Int64(min(fileSize, UInt64(Int64.max))),
            countStyle: .file
        )
    }
}

private enum KernelcacheInspectionError: LocalizedError {
    case emptyFile
    case unsupportedFormat(String)
    case invalidHeader
    case invalidLoadCommands
    case fileTooLarge

    var errorDescription: String? {
        switch self {
        case .emptyFile:
            return "Файл пустой или слишком мал для Mach-O."
        case .unsupportedFormat(let detail):
            return "Не удалось распознать обычный Mach-O 64-bit. \(detail)"
        case .invalidHeader:
            return "Заголовок Mach-O повреждён или неполный."
        case .invalidLoadCommands:
            return "Таблица load commands повреждена или выходит за границы файла."
        case .fileTooLarge:
            return "Таблица load commands превышает безопасный лимит анализа (64 MiB)."
        }
    }
}

private enum KernelcacheInspector {
    private static let machO64LittleEndian: [UInt8] = [0xcf, 0xfa, 0xed, 0xfe]
    private static let machO64BigEndian: [UInt8] = [0xfe, 0xed, 0xfa, 0xcf]
    private static let maxLoadCommandsBytes: UInt32 = 64 * 1024 * 1024
    private static let maxLoadCommands: UInt32 = 100_000
    private static let maxDisplayedSegments = 24
    private static let maxDisplayedFilesetEntries = 32

    // Mach-O load command identifiers.
    private static let lcSegment64: UInt32 = 0x19
    private static let lcUUID: UInt32 = 0x1b
    private static let lcCodeSignature: UInt32 = 0x1d
    private static let lcVersionMinIPhoneOS: UInt32 = 0x25
    private static let lcBuildVersion: UInt32 = 0x32
    private static let lcFilesetEntry: UInt32 = 0x80000035

    static func inspect(_ url: URL) throws -> KernelcacheReport {
        let hasSecurityScope = url.startAccessingSecurityScopedResource()
        defer {
            if hasSecurityScope {
                url.stopAccessingSecurityScopedResource()
            }
        }

        let resourceValues = try url.resourceValues(forKeys: [.fileSizeKey])
        let fileSize = UInt64(max(0, resourceValues.fileSize ?? 0))
        guard fileSize >= 32 else {
            throw KernelcacheInspectionError.emptyFile
        }

        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        let header = try handle.read(upToCount: 32) ?? Data()
        guard header.count == 32 else {
            throw KernelcacheInspectionError.invalidHeader
        }

        let magic = Array(header.prefix(4))
        let littleEndian: Bool
        if magic == machO64LittleEndian {
            littleEndian = true
        } else if magic == machO64BigEndian {
            littleEndian = false
        } else {
            let marker = String(data: header.prefix(4), encoding: .ascii) ?? "неизвестно"
            let detail: String
            if marker == "IM4P" {
                detail = "Похоже на IM4P-контейнер. Нужен уже извлечённый kernelcache Mach-O."
            } else if marker == "bvx2" {
                detail = "Похоже на сжатый LZFSE-поток. Этот просмотрщик не распаковывает контейнеры."
            } else {
                detail = "Сигнатура файла: \(marker)."
            }
            throw KernelcacheInspectionError.unsupportedFormat(detail)
        }

        let cpuTypeValue = readUInt32(header, at: 4, littleEndian: littleEndian)
        let cpuSubtypeValue = readUInt32(header, at: 8, littleEndian: littleEndian)
        let fileTypeValue = readUInt32(header, at: 12, littleEndian: littleEndian)
        let commandCount = readUInt32(header, at: 16, littleEndian: littleEndian)
        let commandBytes = readUInt32(header, at: 20, littleEndian: littleEndian)

        guard commandCount <= maxLoadCommands else {
            throw KernelcacheInspectionError.invalidLoadCommands
        }
        guard commandBytes <= maxLoadCommandsBytes else {
            throw KernelcacheInspectionError.fileTooLarge
        }
        guard UInt64(commandBytes) <= fileSize - 32 else {
            throw KernelcacheInspectionError.invalidLoadCommands
        }

        let commands = try handle.read(upToCount: Int(commandBytes)) ?? Data()
        guard commands.count == Int(commandBytes) else {
            throw KernelcacheInspectionError.invalidLoadCommands
        }

        var cursor = 0
        var uuid: String?
        var minimumOS: String?
        var buildVersion: String?
        var codeSignatureSize: UInt64?
        var segments: [String] = []
        var filesetEntries: [String] = []

        for _ in 0..<commandCount {
            guard cursor >= 0, cursor + 8 <= commands.count else {
                throw KernelcacheInspectionError.invalidLoadCommands
            }

            let command = readUInt32(commands, at: cursor, littleEndian: littleEndian)
            let commandSize = readUInt32(commands, at: cursor + 4, littleEndian: littleEndian)
            guard commandSize >= 8,
                  UInt64(cursor) + UInt64(commandSize) <= UInt64(commands.count) else {
                throw KernelcacheInspectionError.invalidLoadCommands
            }

            let size = Int(commandSize)
            switch command {
            case lcSegment64:
                if size >= 72, segments.count < maxDisplayedSegments {
                    let name = readCString(commands, at: cursor + 8, count: 16)
                    let vmAddress = readUInt64(commands, at: cursor + 24, littleEndian: littleEndian)
                    let vmSize = readUInt64(commands, at: cursor + 32, littleEndian: littleEndian)
                    segments.append(
                        String(
                            format: "%@  vmaddr 0x%016llx  size 0x%llx",
                            name.isEmpty ? "(unnamed)" : name,
                            vmAddress,
                            vmSize
                        )
                    )
                }

            case lcUUID:
                if size >= 24 {
                    let bytes = (0..<16).map { commands[cursor + 8 + $0] }
                    let hex = bytes.map { String(format: "%02X", $0) }
                    uuid = [
                        hex[0...3].joined(),
                        hex[4...5].joined(),
                        hex[6...7].joined(),
                        hex[8...9].joined(),
                        hex[10...15].joined()
                    ].joined(separator: "-")
                }

            case lcCodeSignature:
                if size >= 16 {
                    codeSignatureSize = UInt64(
                        readUInt32(commands, at: cursor + 12, littleEndian: littleEndian)
                    )
                }

            case lcVersionMinIPhoneOS:
                if size >= 16 {
                    let packed = readUInt32(commands, at: cursor + 8, littleEndian: littleEndian)
                    minimumOS = formatPackedVersion(packed)
                }

            case lcBuildVersion:
                if size >= 24 {
                    let platform = readUInt32(commands, at: cursor + 8, littleEndian: littleEndian)
                    let minimum = readUInt32(commands, at: cursor + 12, littleEndian: littleEndian)
                    let sdk = readUInt32(commands, at: cursor + 16, littleEndian: littleEndian)
                    minimumOS = formatPackedVersion(minimum)
                    buildVersion = "platform \(platform), minOS \(formatPackedVersion(minimum)), SDK \(formatPackedVersion(sdk))"
                }

            case lcFilesetEntry:
                if size >= 32, filesetEntries.count < maxDisplayedFilesetEntries {
                    let nameOffset = Int(readUInt32(commands, at: cursor + 24, littleEndian: littleEndian))
                    if nameOffset >= 32, nameOffset < size {
                        let name = readCString(
                            commands,
                            at: cursor + nameOffset,
                            count: size - nameOffset
                        )
                        if !name.isEmpty {
                            filesetEntries.append(name)
                        }
                    }
                }

            default:
                break
            }

            cursor += size
        }

        guard cursor <= commands.count else {
            throw KernelcacheInspectionError.invalidLoadCommands
        }

        // Hash the full source file in bounded chunks; never load the whole
        // kernelcache into memory.
        try handle.seek(toOffset: 0)
        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: 1024 * 1024) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()

        let os = ProcessInfo.processInfo.operatingSystemVersion
        let installedOS = "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)"

        return KernelcacheReport(
            fileName: url.lastPathComponent,
            deviceMachine: currentDeviceMachine(),
            installedOS: installedOS,
            installedBuild: readSysctlString("kern.osversion"),
            fileSize: fileSize,
            sha256: digest,
            architecture: architectureName(cpuType: cpuTypeValue, cpuSubtype: cpuSubtypeValue),
            cpuType: String(format: "0x%08x", cpuTypeValue),
            cpuSubtype: String(format: "0x%08x", cpuSubtypeValue),
            fileType: fileTypeName(fileTypeValue),
            uuid: uuid,
            minimumOS: minimumOS,
            buildVersion: buildVersion,
            loadCommandCount: commandCount,
            segments: segments,
            filesetEntries: filesetEntries,
            codeSignatureSize: codeSignatureSize
        )
    }

    private static func currentDeviceMachine() -> String {
        var systemInfo = utsname()
        guard uname(&systemInfo) == 0 else { return "unavailable" }
        return Mirror(reflecting: systemInfo.machine).children.reduce("") { result, element in
            guard let value = element.value as? Int8, value != 0 else { return result }
            return result + String(UnicodeScalar(UInt8(value)))
        }
    }

    private static func readSysctlString(_ name: String) -> String {
        var size: size_t = 0
        let sizeStatus = name.withCString {
            sysctlbyname($0, nil, &size, nil, 0)
        }
        guard sizeStatus == 0, size > 1 else { return "unavailable" }

        let buffer = UnsafeMutablePointer<CChar>.allocate(capacity: Int(size))
        defer { buffer.deallocate() }
        let readStatus = name.withCString {
            sysctlbyname($0, UnsafeMutableRawPointer(buffer), &size, nil, 0)
        }
        guard readStatus == 0 else { return "unavailable" }
        return String(cString: buffer)
    }

    private static func readUInt32(_ data: Data, at offset: Int, littleEndian: Bool) -> UInt32 {
        guard offset >= 0, offset + 4 <= data.count else { return 0 }
        let b0 = UInt32(data[offset])
        let b1 = UInt32(data[offset + 1])
        let b2 = UInt32(data[offset + 2])
        let b3 = UInt32(data[offset + 3])
        if littleEndian {
            return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
        }
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }

    private static func readUInt64(_ data: Data, at offset: Int, littleEndian: Bool) -> UInt64 {
        guard offset >= 0, offset + 8 <= data.count else { return 0 }
        var result: UInt64 = 0
        if littleEndian {
            for index in 0..<8 {
                result |= UInt64(data[offset + index]) << (index * 8)
            }
        } else {
            for index in 0..<8 {
                result = (result << 8) | UInt64(data[offset + index])
            }
        }
        return result
    }

    private static func readCString(_ data: Data, at offset: Int, count: Int) -> String {
        guard offset >= 0, count > 0, offset + count <= data.count else { return "" }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(count)
        for index in 0..<count {
            let byte = data[offset + index]
            if byte == 0 { break }
            bytes.append(byte)
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func architectureName(cpuType: UInt32, cpuSubtype: UInt32) -> String {
        switch cpuType {
        case 0x0100000c:
            return (cpuSubtype & 0xff) == 2 ? "ARM64e" : "ARM64"
        case 0x0200000c:
            return "ARM64_32"
        case 0x01000007:
            return "x86_64"
        default:
            return "Unknown"
        }
    }

    private static func fileTypeName(_ value: UInt32) -> String {
        switch value {
        case 1: return "MH_OBJECT"
        case 2: return "MH_EXECUTE"
        case 6: return "MH_DYLIB"
        case 8: return "MH_BUNDLE"
        case 0x0c: return "MH_FILESET"
        default: return String(format: "Unknown (0x%x)", value)
        }
    }

    private static func formatPackedVersion(_ value: UInt32) -> String {
        let major = (value >> 16) & 0xffff
        let minor = (value >> 8) & 0xff
        let patch = value & 0xff
        return "\(major).\(minor).\(patch)"
    }
}

struct KernelcacheInspectorView: View {
    @State private var showingImporter = false
    @State private var isInspecting = false
    @State private var report: KernelcacheReport?
    @State private var errorMessage: String?

    var body: some View {
        NavigationView {
            List {
                Section {
                    Text("Выбери kernelcache из приложения «Файлы». Анализ выполняется локально на устройстве.")
                        .font(.subheadline)
                        .foregroundColor(.secondary)

                    Button {
                        showingImporter = true
                    } label: {
                        Label("Выбрать kernelcache", systemImage: "doc.badge.plus")
                    }
                    .disabled(isInspecting)

                    if isInspecting {
                        HStack(spacing: 12) {
                            ProgressView()
                            Text("Чтение файла и расчёт SHA-256…")
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                    }
                }

                if let report {
                    Section("Этот iPhone") {
                        infoRow("Модель", report.deviceMachine)
                        infoRow("Установленная iOS", report.installedOS)
                        infoRow("Текущий build", report.installedBuild, monospaced: true)
                    }

                    Section("Файл") {
                        infoRow("Имя", report.fileName)
                        infoRow("Размер", report.formattedFileSize)
                        infoRow("SHA-256", report.sha256, monospaced: true)
                    }

                    Section("Mach-O") {
                        infoRow("Формат", "64-bit Mach-O")
                        infoRow("Архитектура", report.architecture)
                        infoRow("CPU type", report.cpuType, monospaced: true)
                        infoRow("CPU subtype", report.cpuSubtype, monospaced: true)
                        infoRow("File type", report.fileType)
                        infoRow("Load commands", String(report.loadCommandCount))
                        if let uuid = report.uuid {
                            infoRow("UUID", uuid, monospaced: true)
                        }
                        if let minimumOS = report.minimumOS {
                            infoRow("Минимальная OS", minimumOS)
                        }
                        if let buildVersion = report.buildVersion {
                            infoRow("Build metadata", buildVersion)
                        }
                        if let signatureSize = report.codeSignatureSize {
                            infoRow("Code signature data", ByteCountFormatter.string(
                                fromByteCount: Int64(signatureSize),
                                countStyle: .file
                            ))
                        }
                    }

                    if !report.segments.isEmpty {
                        Section("Сегменты (первые \(report.segments.count))") {
                            ForEach(Array(report.segments.enumerated()), id: \.offset) { item in
                                Text(item.element)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                            }
                        }
                    }

                    if !report.filesetEntries.isEmpty {
                        Section("Fileset entries (первые \(report.filesetEntries.count))") {
                            ForEach(report.filesetEntries, id: \.self) { entry in
                                Text(entry)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                            }
                        }
                    }

                    Section {
                        Label(
                            "Только статический разбор. Файл не исполняется, не патчится и не используется для KRW.",
                            systemImage: "lock.shield"
                        )
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    }
                }
            }
            .navigationTitle("Kernelcache")
            .navigationBarTitleDisplayMode(.inline)
        }
        .fileImporter(
            isPresented: $showingImporter,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                guard let url = urls.first else { return }
                inspect(url)
            case .failure(let error):
                errorMessage = error.localizedDescription
            }
        }
        .alert("Не удалось открыть файл", isPresented: Binding(
            get: { errorMessage != nil },
            set: { if !$0 { errorMessage = nil } }
        )) {
            Button("OK", role: .cancel) {
                errorMessage = nil
            }
        } message: {
            Text(errorMessage ?? "Неизвестная ошибка.")
        }
    }

    @ViewBuilder
    private func infoRow(_ title: String, _ value: String, monospaced: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption)
                .foregroundColor(.secondary)
            Text(value)
                .font(monospaced ? Font.system(.footnote, design: .monospaced) : Font.footnote)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 2)
    }

    private func inspect(_ url: URL) {
        isInspecting = true
        errorMessage = nil

        Task {
            do {
                let newReport = try await Task.detached(priority: .userInitiated) {
                    try KernelcacheInspector.inspect(url)
                }.value
                report = newReport
                isInspecting = false
            } catch {
                isInspecting = false
                errorMessage = error.localizedDescription
            }
        }
    }
}
