// One process per lease. stdin/stdout are a byte pipe to a *guest* listener.
// No IP device, host listeners, shares, guest-controlled paths or shell.
import Foundation
import Virtualization

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

func relay(_ source: Int32, _ target: Int32) {
    var buf = [UInt8](repeating: 0, count: 65536)
    while true {
        let n = read(source, &buf, buf.count)
        if n < 0 && errno == EINTR { continue }
        if n <= 0 { exit(0) }
        buf.withUnsafeBytes { bytes in
            var offset = 0
            while offset < n {
                let sent = write(target, bytes.baseAddress! + offset, n - offset)
                if sent < 0 && errno == EINTR { continue }
                if sent <= 0 { exit(0) }
                offset += sent
            }
        }
    }
}

final class Monitor: NSObject, VZVirtualMachineDelegate {
    let machine: VZVirtualMachine
    var channel: VZVirtioSocketConnection?
    let parent = getppid()
    let started = ProcessInfo.processInfo.systemUptime
    let lifetime: TimeInterval

    init(_ args: [String]) throws {
        guard args.count == 6, let cpu = Int(args[2]), (1...4).contains(cpu),
              let memory = UInt64(args[3]), (512...4096).contains(memory),
              let ttl = TimeInterval(args[4]), (1...3600).contains(ttl),
              ["new", "restore"].contains(args[5]) else { fail("Invalid host arguments") }
        lifetime = ttl
        let image = URL(fileURLWithPath: args[1], isDirectory: true)
        let config = VZVirtualMachineConfiguration()
        let boot = VZLinuxBootLoader(kernelURL: image.appendingPathComponent("Image"))
        boot.initialRamdiskURL = image.appendingPathComponent("initrd")
        boot.commandLine = "console=hvc0 panic=-1 quiet stackbrd=" + args[5]
        config.bootLoader = boot
        config.cpuCount = cpu
        config.memorySize = memory * 1048576
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        let log = VZVirtioConsoleDeviceSerialPortConfiguration()
        log.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: nil, fileHandleForWriting: FileHandle.standardError)
        config.serialPorts = [log]
        let system = try VZDiskImageStorageDeviceAttachment(
            url: image.appendingPathComponent("root.raw"), readOnly: true)
        let work = try VZDiskImageStorageDeviceAttachment(
            url: URL(fileURLWithPath: "work.raw"), readOnly: false)
        config.storageDevices = [
            VZVirtioBlockDeviceConfiguration(attachment: system),
            VZVirtioBlockDeviceConfiguration(attachment: work),
        ]
        try config.validate()
        machine = VZVirtualMachine(configuration: config)
        super.init()
        machine.delegate = self
    }

    func run() {
        watchdog()
        machine.start { result in
            if case .failure(let error) = result { fail("VZ start: \(error)") }
            self.connect()
        }
    }

    func watchdog() {
        let elapsed = ProcessInfo.processInfo.systemUptime - started
        if parent == 1 || getppid() != parent || elapsed >= lifetime { exit(1) }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { self.watchdog() }
    }

    func connect() {
        guard let device = machine.socketDevices.first as? VZVirtioSocketDevice else {
            fail("Missing vsock transport")
        }
        device.connect(toPort: 4050) { result in
            switch result {
            case .success(let connection):
                self.channel = connection
                let fd = connection.fileDescriptor
                guard fd >= 0, fcntl(fd, F_SETFL, 0) != -1 else { fail("Missing socket") }
                DispatchQueue.global().async { relay(STDIN_FILENO, fd) }
                DispatchQueue.global().async { relay(fd, STDOUT_FILENO) }
            case .failure:
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { self.connect() }
            }
        }
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) { exit(0) }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        fail("VZ stop: \(error)")
    }
}

signal(SIGPIPE, SIG_IGN)
guard VZVirtualMachine.isSupported else { fail("VZ unsupported") }
if CommandLine.arguments == [CommandLine.arguments[0], "--probe"] {
    print("stackbrd-vz-1")
    exit(0)
}
do {
    let monitor = try Monitor(CommandLine.arguments)
    monitor.run()
    dispatchMain()
} catch {
    fail("VZ configuration: \(error)")
}
