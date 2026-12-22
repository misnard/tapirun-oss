import XCTest
import UIKit

// This UI test lives in its own runner. Only the runner exchanges files with
// the host. The target application is launched independently by simctl.
final class ReplayDriver: XCTestCase {
    private var failure: String?

    override func record(_ issue: XCTIssue) {
        failure = issue.compactDescription
    }

    @MainActor
    func testServe() throws {
        continueAfterFailure = true
        let box = URL.documentsDirectory.appending(path: "ios-replay")
        try FileManager.default.createDirectory(at: box, withIntermediateDirectories: true)
        let request = box.appending(path: "request.json")
        try Data(UUID().uuidString.utf8).write(to: box.appending(path: "ready"), options: .atomic)
        var deadline = Date().addingTimeInterval(3600)
        while Date() < deadline {
            guard FileManager.default.fileExists(atPath: request.path) else {
                RunLoop.current.run(until: Date().addingTimeInterval(0.025))
                continue
            }
            let command = try JSONDecoder().decode(Command.self, from: Data(contentsOf: request))
            try FileManager.default.removeItem(at: request)
            if command.op == "quit" { return }
            failure = nil
            let reply: [String: Any]
            do {
                let value = try perform(command)
                if let failure { throw DriverError(message: failure) }
                reply = ["result": value]
            } catch {
                reply = ["error": error.localizedDescription]
            }
            let data = try JSONSerialization.data(withJSONObject: reply)
            try data.write(to: box.appending(path: command.id.uuidString + ".json"), options: .atomic)
            deadline = Date().addingTimeInterval(3600)
        }
    }

    // Encode small agent previews inside the existing runner. This avoids
    // starting another simctl process and transferring a full-resolution bitmap.
    @MainActor
    private func preview(_ c: Command) throws -> [String: Any] {
        try autoreleasepool {
            let image = XCUIScreen.main.screenshot().image
            guard let source = image.cgImage, let requested = c.width,
                  (128...1024).contains(requested) else {
                throw DriverError(message: "Cannot read screen pixels")
            }
            let width = min(source.width, requested)
            let height = Int((Double(image.size.height) * Double(width) / Double(image.size.width)).rounded())
            let size = CGSize(width: width, height: height)
            let format = UIGraphicsImageRendererFormat()
            format.scale = 1
            format.opaque = true
            format.preferredRange = .standard
            let rendered = UIGraphicsImageRenderer(size: size, format: format).image { context in
                context.cgContext.interpolationQuality = .high
                image.draw(in: CGRect(origin: .zero, size: size))
            }
            guard let bytes = rendered.jpegData(compressionQuality: 0.88) else {
                throw DriverError(message: "Cannot encode preview")
            }
            let output = URL.documentsDirectory.appending(path: "ios-replay").appending(path: "preview.jpg")
            try bytes.write(to: output, options: .atomic)
            return ["width": width, "height": height]
        }
    }

    @MainActor
    private func perform(_ c: Command) throws -> [String: Any] {
        if c.op == "preview" {
            return try preview(c)
        }
        let app = XCUIApplication(bundleIdentifier: c.bundle)
        // simctl launch can return its PID before SpringBoard presents the app.
        if c.op == "await_foreground" {
            guard app.wait(for: .runningForeground, timeout: 15) else {
                throw DriverError(message: "Application did not enter the foreground")
            }
            let screen = try app.snapshot()
            return ["foreground": true, "name": screen.label]
        }
        guard app.state == .runningForeground else {
            throw DriverError(message: "Application is not in the foreground (state \(app.state.rawValue))")
        }
        let start = Date().timeIntervalSince1970
        switch c.op {
        case "rotate":
            let orientations: [String: UIDeviceOrientation] = [
                "portrait": .portrait, "left": .landscapeLeft, "right": .landscapeRight
            ]
            guard let orientation = orientations[c.text ?? ""] else {
                throw DriverError(message: "Invalid orientation")
            }
            XCUIDevice.shared.orientation = orientation
            guard XCUIDevice.shared.orientation == orientation else {
                throw DriverError(message: "Rotation failed")
            }
            return [:]
        case "inspect":
            return ["root": try app.snapshot().dictionaryRepresentation]
        case "tap", "press", "drag":
            let origin = app.coordinate(withNormalizedOffset: .zero)
            guard let x = c.x, let y = c.y else { throw DriverError(message: "Missing coordinates") }
            // Resolve unique native controls again at event time. Their frames
            // can shift between the snapshot and the end of a transition.
            if let type = c.role.flatMap(XCUIElement.ElementType.init(rawValue:)),
               let name = c.identifier ?? c.label {
                let key = c.identifier != nil ? "identifier" : "label"
                let query = app.descendants(matching: type)
                    .matching(NSPredicate(format: "%K == %@", key, name))
                if query.count == 1 {
                    let control = query.firstMatch
                    guard control.isHittable && control.isEnabled else {
                        throw DriverError(message: "Matching control is not hittable")
                    }
                    let frame = control.frame
                    let instant = Date().timeIntervalSince1970
                    if c.op == "press" {
                        control.press(forDuration: c.duration ?? 0.8)
                    } else {
                        control.tap()
                    }
                    return ["started": instant, "x": frame.midX, "y": frame.midY]
                }
            }
            let point = origin.withOffset(CGVector(dx: x, dy: y))
            if c.op == "drag", let x2 = c.x2, let y2 = c.y2 {
                let end = origin.withOffset(CGVector(dx: x2, dy: y2))
                point.press(forDuration: 0.06, thenDragTo: end,
                            withVelocity: XCUIGestureVelocity(rawValue: c.velocity ?? 900),
                            thenHoldForDuration: 0.04)
            } else if c.op == "press" {
                point.press(forDuration: c.duration ?? 0.8)
            } else {
                point.tap()
            }
        case "type":
            app.typeText(c.text ?? "")
        default:
            throw DriverError(message: "Unknown command")
        }
        return ["started": start]
    }
}

private struct Command: Decodable {
    let id: UUID
    let bundle: String
    let op: String
    let text, label, identifier: String?
    let role: UInt?
    let width: Int?
    let x, y, x2, y2, velocity, duration: Double?
}

private struct DriverError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}
