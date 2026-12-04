import SwiftUI

private struct PageHeader: View {
    let title: String
    let back: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Button(action: back) { Image(systemName: "chevron.left") }
                .buttonStyle(.borderless).accessibilityLabel("Back")
            Text(title).font(.headline)
        }
        .padding(14)
        Divider()
    }
}

/// A code for one new device: `worm pair`, running until it's used, expires or is
/// cancelled. Not tied to the panel, which closes when you click elsewhere.
@MainActor @Observable
final class Pairing {
    private(set) var command: String?
    private(set) var result: (ok: Bool, text: String)?
    @ObservationIgnored private let process = Process()

    /// A line of `worm pair --json`.
    private struct Event: Decodable {
        var code: String?
        var paired: String?
        var error: String?
    }

    init() {
        process.executableURL = Daemon.worm
        process.arguments = ["pair", "--json"]
        let out = Pipe()
        process.standardOutput = out
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch {
            result = (false, error.localizedDescription)
            return
        }
        Task {
            for await line in out.lines {
                guard let e = try? JSONDecoder().decode(Event.self, from: Data(line.utf8)) else { continue }
                if let c = e.code { command = "worm join \(c)" }
                if let name = e.paired { result = (true, "Paired with \(name).") }
                if let why = e.error { result = (false, why) }
            }
            if result == nil { result = (false, "Pairing stopped.") }
        }
    }

    func cancel() {
        if process.isRunning { process.terminate() }
    }
}

struct PairPage: View {
    let pairing: Pairing
    /// Leaving the page cancels the code.
    let done: () -> Void

    var body: some View {
        PageHeader(title: "Add a Device", back: done)
        VStack(alignment: .leading, spacing: 10) {
            if let result = pairing.result {
                Label(result.text, systemImage: result.ok ? "checkmark.circle.fill" : "xmark.circle.fill")
                    .foregroundStyle(result.ok ? .green : .red)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Done", action: done)
            } else if let command = pairing.command {
                Text("On the other device, run this, or paste it into Wormdrive under Join Another Device:")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text(command).font(.body.monospaced()).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
                HStack {
                    Button("Copy") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(command, forType: .string)
                    }
                    Spacer()
                    ProgressView().controlSize(.small)
                    Text("Waiting").font(.callout).foregroundStyle(.secondary)
                }
                Text("It works once, and for a few minutes. The other device gets your folders' keys.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else {
                ProgressView().controlSize(.small)
            }
        }
        .padding(14)
    }
}

struct JoinPage: View {
    @Binding var page: Panel.Page
    @State private var code = ""
    @State private var joining = false
    @State private var result: (ok: Bool, text: String)?

    var body: some View {
        PageHeader(title: "Join Another Device") { page = .main }
        VStack(alignment: .leading, spacing: 10) {
            Text("On the other device, choose Add Device or run “worm pair”. Then paste what it shows:")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            TextField("Code", text: $code)
                .textFieldStyle(.roundedBorder).font(.body.monospaced()).onSubmit(join)
            HStack {
                Button("Join", action: join).buttonStyle(.borderedProminent).disabled(args.isEmpty || joining)
                if joining { ProgressView().controlSize(.small) }
            }
            if let result {
                Text(result.text).font(.callout).foregroundStyle(result.ok ? AnyShapeStyle(.primary) : AnyShapeStyle(.red))
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
        }
        .padding(14)
    }

    /// The code alone, or the whole `worm join …` command. Nothing else is passed on.
    private var args: [String] {
        var words = code.split(whereSeparator: \.isWhitespace).map(String.init)
        if words.starts(with: ["worm", "join"]) { words.removeFirst(2) }
        return words.count == 1 && !words[0].hasPrefix("-") ? words : []
    }

    private func join() {
        guard !args.isEmpty, !joining else { return }
        joining = true
        Task {
            let (ok, text) = await Daemon.run(["join"] + args)
            joining = false
            result = (ok, ok ? text.components(separatedBy: "\n\n")[0] : text)
        }
    }
}
