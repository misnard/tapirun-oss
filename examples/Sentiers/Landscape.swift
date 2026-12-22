import SwiftUI

extension Color {
    init(hex: Int) {
        self.init(red: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255,
                  blue: Double(hex & 255) / 255)
    }
    static let pine = Color(hex: 0x153D32)
    static let paper = Color(hex: 0xF9F8F1)
    static let clay = Color(hex: 0xB74422)
}

// The postcards use the same print plates with different inks.
struct Landscape: View {
    let edition: Int
    static let inks = [
        [0x81BFC5, 0xFFE4AB, 0xFA8043, 0x708F92, 0x365F70, 0x1D7D78, 0x7CC6B3, 0x145342, 0x0C352D],
        [0xECAA87, 0xFFE4AF, 0xFFEEB6, 0xC56C4E, 0x883F34, 0xCA7855, 0xECB971, 0x672D29, 0x381F26],
        [0x779CC2, 0xEBDAF0, 0xFFE2A9, 0x8183A3, 0x4F5382, 0x4D82A0, 0x91B9CF, 0x32395D, 0x161E3D]
    ]

    var body: some View {
        Canvas(opaque: true) { g, size in
            let ink = Self.inks[edition % Self.inks.count].map(Color.init(hex:))
            let w = size.width, h = size.height
            func point(_ x: Double, _ y: Double) -> CGPoint { CGPoint(x: x * w, y: y * h) }
            func plate(_ color: Color, _ vertices: [(Double, Double)]) {
                var path = Path()
                path.addLines(vertices.map { point($0.0, $0.1) })
                path.closeSubpath()
                g.fill(path, with: .color(color))
            }
            func wash(_ top: Double, _ bottom: Double, _ a: Color, _ b: Color) {
                g.fill(Path(CGRect(x: 0, y: h * top, width: w, height: h * (bottom - top))),
                       with: .linearGradient(Gradient(colors: [a,b]), startPoint: point(0,top),
                                             endPoint: point(0,bottom)))
            }
            wash(0, 1, ink[0], ink[1])
            let r = min(w,h) * 0.145
            let sun = point(0.72, 0.29)
            g.fill(Path(ellipseIn: CGRect(x: sun.x-r, y: sun.y-r, width: 2*r, height: 2*r)), with: .color(ink[2]))
            for (x,y) in [(0.51,0.22), (0.56,0.18), (0.58,0.24)] {
                var bird = Path()
                bird.move(to: point(x-0.017,y))
                bird.addQuadCurve(to: point(x,y+0.013), control: point(x-0.004,y))
                bird.addQuadCurve(to: point(x+0.017,y), control: point(x+0.005,y))
                g.stroke(bird, with: .color(ink[8]), lineWidth: w*0.003)
            }
            plate(ink[3], [(0,0.34),(0.14,0.21),(0.22,0.30),(0.33,0.11),(0.37,0.19),
                           (0.40,0.20),(0.56,0.47),(0.68,0.34),(0.75,0.41),(0.92,0.20),
                           (1,0.29),(1,0.72),(0,0.72)])
            plate(ink[4], [(0.33,0.11),(0.37,0.19),(0.40,0.20),(0.56,0.47),(0.7,0.62),
                           (0.44,0.63),(0.35,0.43),(0.385,0.45),(0.31,0.28)])
            plate(Color.paper, [(0.21,0.32),(0.33,0.11),(0.37,0.19),(0.4,0.2),(0.47,0.32),
                                (0.39,0.26),(0.37,0.28),(0.333,0.20),(0.28,0.32),(0.29,0.25)])
            plate(ink[4], [(0.52,0.61),(0.73,0.44),(0.76,0.46),(0.93,0.31),(1,0.3),(1,0.7)])
            plate(ink[5], [(0,0.29),(0.18,0.45),(0.30,0.47),(0.54,0.61),(0.75,0.55),
                           (0.88,0.45),(1,0.40),(1,0.68),(0,0.68)])
            wash(0.62, 1, ink[6], ink[5])
            for i in 0..<18 {
                let x = 0.69 + sin(Double(i)*6.8)*0.051
                let y = 0.63 + Double(i)*0.0135
                let length = 0.015 + Double((i*31)%5)*0.012
                plate(ink[1].opacity(0.7), [(x-length,y),(x+length,y),(x,y+0.005)])
            }
            plate(ink[7], [(0,0.41),(0.13,0.46),(0.23,0.58),(0.46,0.69),(0,0.67)])
            plate(ink[7], [(1,0.53),(0.84,0.67),(0.66,0.78),(1,0.84)])
            plate(ink[8], [(0,0.68),(0.37,0.82),(0.64,0.96),(0.95,0.77),(1,0.78),(1,1),(0,1)])
            for j in 0..<62 {
                let i = Double(j)
                let left = j < 31
                let x = left ? i*0.014 : 1 - (i-31)*0.013
                let edge = left ? x : (1-x)
                let y = 0.745 + edge*0.52
                let length = (0.12 + 0.35*pow(cos(i*3.79), 4)) * (1-edge*1.95)
                for k in 0..<4 {
                    let top = y-length*(1-Double(k)*0.21)
                    let radius = length*h/w*(0.085+Double(k)*0.037)
                    plate(ink[8], [(x,top),(x-radius,top+length*0.45),(x+radius,top+length*0.45)])
                }
            }
        }.accessibilityHidden(true)
    }
}
