import Foundation

extension Pipe {
    /// What a process prints, line by line. Not `FileHandle.bytes`: its blocking reads
    /// hold each other up, so with one quiet process running no other is heard.
    var lines: AsyncStream<String> {
        let handle = fileHandleForReading
        return AsyncStream { out in
            Thread.detachNewThread {
                var buffer = Data()
                while true {
                    let data = handle.availableData
                    if data.isEmpty { break }
                    buffer.append(data)
                    while let end = buffer.firstIndex(of: 0x0A) {
                        out.yield(String(decoding: buffer[..<end], as: UTF8.self))
                        buffer = Data(buffer[(end + 1)...])
                    }
                }
                out.finish()
            }
        }
    }
}
