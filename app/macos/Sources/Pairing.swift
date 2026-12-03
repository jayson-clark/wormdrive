import SwiftUI

private struct PageHeader: View {
    let title: String
    @Binding var page: Panel.Page

    var body: some View {
        HStack(spacing: 8) {
            Button { page = .main } label: { Image(systemName: "chevron.left") }
                .buttonStyle(.borderless).accessibilityLabel("Back")
            Text(title).font(.headline)
        }
        .padding(14)
        Divider()
    }
}

/// Runs `worm pair` and shows the code it's waiting with.
struct PairPage: View {
    @Binding var page: Panel.Page
    @State private var command: String?
    @State private var result: (ok: Bool, text: String)?

    var body: some View {
        PageHeader(title: "Add a Device", page: $page)
        VStack(alignment: .leading, spacing: 10) {
            if let result {
                Label(result.text, systemImage: result.ok ? "checkmark.circle.fill" : "xmark.circle.fill")
                    .foregroundStyle(result.ok ? .green : .red)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Done") { page = .main }
            } else if let command {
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
        // Leaving the page cancels the code.
        .task { await pair() }
    }

    private func pair() async {
        let p = Process()
        p.executableURL = Daemon.worm
        p.arguments = ["pair", "--attached"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = out
        do { try p.run() } catch {
            result = (false, error.localizedDescription)
            return
        }
        await withTaskCancellationHandler {
            var last = ""
            for await line in out.lines {
                let l = line.trimmingCharacters(in: .whitespaces)
                if l.hasPrefix("worm join ") { command = l }
                if l.hasPrefix("Paired with ") { result = (true, l) }
                if l.hasPrefix("worm: ") { last = String(l.dropFirst(6)) }
            }
            if result == nil && !Task.isCancelled {
                result = (false, last.isEmpty ? "Pairing stopped." : last)
            }
        } onCancel: {
            p.terminate()
        }
    }
}

struct JoinPage: View {
    @Binding var page: Panel.Page
    @State private var code = ""
    @State private var joining = false
    @State private var result: (ok: Bool, text: String)?

    var body: some View {
        PageHeader(title: "Join Another Device", page: $page)
        VStack(alignment: .leading, spacing: 10) {
            Text("On the other device, choose Add Device or run “worm pair”. Then paste what it shows:")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            TextField("7-sugar-oven-glimpse", text: $code)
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
        guard let code = words.first, !code.hasPrefix("-") else { return [] }
        if words.count == 1 { return [code] }
        return words.count == 3 && words[1] == "--from" ? [code, "--from", words[2]] : []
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
