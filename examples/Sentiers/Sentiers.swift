import SwiftUI

@main
struct Sentiers: App {
    var body: some Scene {
        WindowGroup {
            Library().tint(.pine).preferredColorScheme(.light)
        }
    }
}

struct Trail: Identifiable {
    let id: Int
    let name, region, length, time, ascent: String
    static let all = [
        Trail(id: 0, name: "Lac d’Anterne", region: "Haute-Savoie", length: "14 km", time: "5 h 30", ascent: "860 m"),
        Trail(id: 1, name: "Les Ocres de Rustrel", region: "Vaucluse", length: "4,2 km", time: "1 h 45", ascent: "110 m"),
        Trail(id: 2, name: "Le pic du Midi", region: "Hautes-Pyrénées", length: "12 km", time: "4 h 50", ascent: "780 m"),
        Trail(id: 3, name: "Les lacs des Millefonts", region: "Alpes-Maritimes", length: "8 km", time: "3 h 20", ascent: "480 m"),
        Trail(id: 4, name: "La crête des Gittes", region: "Savoie", length: "9 km", time: "3 h 45", ascent: "530 m")
    ]
}

private extension View {
    func headline(size: CGFloat = 34) -> some View {
        font(.system(size: size, weight: .semibold, design: .serif)).foregroundStyle(Color.pine)
    }
    func primaryButton() -> some View {
        font(.headline).frame(maxWidth: .infinity).padding(.vertical, 18)
            .foregroundStyle(.white).background(Color.pine, in: Capsule())
    }
    func kicker() -> some View {
        font(.caption.bold()).tracking(1.7).textCase(.uppercase).foregroundStyle(Color.clay)
    }
}

enum Page: Hashable {
    case detail(Int), plan(Int), checklist(Int, String), saved
}

struct Library: View {
    @State private var path: [Page] = []
    @AppStorage("bookmarks") private var saved = 0

    var body: some View {
        NavigationStack(path: $path) {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    HStack {
                        Image(systemName: "mountain.2.fill").font(.title2)
                        Text("Sentiers").font(.system(.title3, design: .rounded, weight: .bold))
                        Spacer()
                        Button { path.append(.saved) } label: {
                            Label("Favoris", systemImage: saved == 0 ? "heart" : "heart.fill")
                                .font(.subheadline.bold()).padding(.horizontal, 14).padding(.vertical, 11)
                                .background(Color.pine.opacity(0.08), in: Capsule())
                        }
                    }.foregroundStyle(Color.pine)
                    Text("Où partir ?").headline(size: 42)
                    let hero = Trail.all[0]
                    Button { path.append(.detail(0)) } label: {
                        Landscape(edition: 0).frame(height: 294)
                            .overlay(alignment: .bottomLeading) {
                                VStack(alignment: .leading, spacing: 5) {
                                    Text(hero.region.uppercased()).font(.caption.bold()).tracking(2)
                                    Text(hero.name).font(.system(size: 30, weight: .bold, design: .serif))
                                    Label("\(hero.length)    ·    \(hero.time)", systemImage: "figure.hiking")
                                        .font(.subheadline.weight(.medium))
                                }.padding(20).foregroundStyle(.white)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(LinearGradient(colors: [.clear, .pine.opacity(0.95)], startPoint: .top, endPoint: .bottom))
                            }
                            .clipShape(RoundedRectangle(cornerRadius: 24))
                    }.buttonStyle(.plain).accessibilityLabel(hero.name)
                    Text("À découvrir").headline(size: 25).padding(.top, 6)
                    rows(Array(Trail.all.dropFirst()))
                }.padding(.horizontal, 20).padding(.vertical, 12)
            }
            .background(Color.paper)
            .toolbar(.hidden, for: .navigationBar)
            .navigationDestination(for: Page.self) { page in
                switch page {
                case let .detail(i): detail(Trail.all[i])
                case let .plan(i): Planner(trail: Trail.all[i], path: $path)
                case let .checklist(i, name): Checklist(trail: Trail.all[i], name: name, path: $path)
                case .saved:
                    ScrollView {
                        VStack(alignment: .leading, spacing: 20) {
                            Text("Mes favoris").headline()
                            if saved == 0 {
                                Text("Touchez le cœur d’un itinéraire pour le garder ici.").foregroundStyle(.secondary)
                            }
                            rows(Trail.all.filter { saved & (1 << $0.id) != 0 })
                            Button("Explorer les sentiers") { path = [] }.font(.headline).padding(.top)
                        }.frame(maxWidth: .infinity, alignment: .leading).padding(20)
                    }.background(Color.paper)
                }
            }
        }
    }

    private func rows(_ trails: [Trail]) -> some View {
        ForEach(trails) { trail in
            Button { path.append(.detail(trail.id)) } label: {
                HStack(spacing: 14) {
                    Landscape(edition: trail.id).frame(width: 86, height: 72)
                        .clipShape(RoundedRectangle(cornerRadius: 14))
                    VStack(alignment: .leading, spacing: 6) {
                        Text(trail.name).font(.headline).foregroundStyle(Color.pine)
                        Text("\(trail.region)  ·  \(trail.time)").font(.subheadline).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Image(systemName: saved & (1 << trail.id) != 0 ? "heart.fill" : "chevron.right")
                        .foregroundStyle(Color.clay)
                }
            }.buttonStyle(.plain).accessibilityLabel(trail.name)
            Divider()
        }
    }

    private func detail(_ trail: Trail) -> some View {
        let favorite = saved & (1 << trail.id) != 0
        return ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Landscape(edition: trail.id).frame(height: 260).clipShape(RoundedRectangle(cornerRadius: 24))
                HStack {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(trail.region).kicker()
                        Text(trail.name).headline()
                    }
                    Spacer()
                    Button {
                        withAnimation(.spring(duration: 0.4)) { saved ^= 1 << trail.id }
                    } label: {
                        Image(systemName: favorite ? "heart.fill" : "heart")
                            .font(.title2.bold()).foregroundStyle(Color.clay)
                            .frame(width: 52, height: 52).background(Color.clay.opacity(0.10), in: Circle())
                            .symbolEffect(.bounce, value: favorite)
                    }.accessibilityLabel(favorite ? "Retirer des favoris" : "Ajouter aux favoris")
                }
                Divider()
                HStack {
                    stat("Distance", trail.length)
                    stat("Durée", trail.time)
                    stat("Dénivelé", trail.ascent)
                }
                Divider()
                Text(trail.id == 0 ? "Au-dessus de la forêt, la pente s’adoucit. Le lac apparaît au pied des falaises des Fiz. Levez les yeux, les gypaètes planent souvent ici." : "Prenez le temps de faire une pause au sommet avant de retrouver le chemin du retour.")
                    .lineSpacing(5).foregroundStyle(Color.pine)
            }.padding(.horizontal, 20).padding(.vertical, 12)
        }
        .safeAreaInset(edge: .bottom) {
            Button { path.append(.plan(trail.id)) } label: {
                Label("Préparer ma sortie", systemImage: "backpack").primaryButton()
            }.padding(20).background(Color.paper)
        }.background(Color.paper).navigationBarTitleDisplayMode(.inline)
    }

    private func stat(_ name: String, _ amount: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(name).foregroundStyle(.secondary).font(.subheadline)
            Text(amount).font(.title3.bold()).foregroundStyle(Color.pine)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct Planner: View {
    let trail: Trail
    @Binding var path: [Page]
    @State private var name = ""
    @State private var count = 1

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                Text(trail.name).kicker()
                Text("Préparer ma sortie").headline()
                Text("Qui organise la sortie ?").font(.headline)
                TextField("Prénom", text: $name)
                    .autocorrectionDisabled().submitLabel(.done).padding(18)
                    .background(.white, in: RoundedRectangle(cornerRadius: 14))
                    .overlay(RoundedRectangle(cornerRadius: 14).stroke(Color.pine.opacity(0.22)))
                Stepper(value: $count, in: 1...12) {
                    Text(count == 1 ? "1 marcheur" : "\(count) marcheurs").font(.headline)
                }
                let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
                Button { path.append(.checklist(trail.id, trimmed)) } label: {
                    Text("Créer ma liste").primaryButton()
                }.disabled(trimmed.isEmpty).opacity(trimmed.isEmpty ? 0.38 : 1)
                    .animation(.easeInOut, value: trimmed.isEmpty)
                Label("Prévoir \(count * 2) litres d’eau pour le groupe.", systemImage: "drop")
                    .foregroundStyle(.secondary).font(.subheadline)
            }.padding(22)
        }.background(Color.paper).navigationBarTitleDisplayMode(.inline)
    }
}

struct Checklist: View {
    let trail: Trail
    let name: String
    @Binding var path: [Page]
    @State private var packed: Set<String> = []
    let items = ["Gourde", "Carte du massif", "Veste imperméable", "Lunettes de soleil",
                 "Casquette", "Pique-nique", "Crème solaire", "Lampe frontale",
                 "Trousse de secours", "Batterie de secours", "Polaire", "Bâtons"]

    var body: some View {
        List {
            VStack(alignment: .leading, spacing: 10) {
                Landscape(edition: trail.id).frame(height: 154).clipShape(RoundedRectangle(cornerRadius: 18))
                Text(trail.name).kicker().padding(.top, 12)
                Text("Sortie de \(name)").headline(size: 30)
                Text("Sac à dos  ·  \(packed.count) / \(items.count)").font(.subheadline.bold())
                ProgressView(value: Double(packed.count), total: Double(items.count)).tint(Color.clay)
            }.padding(.bottom, 14).listRowBackground(Color.clear).listRowSeparator(.hidden)
            ForEach(items, id: \.self) { item in
                Button {
                    withAnimation(.snappy) {
                        if !packed.insert(item).inserted { packed.remove(item) }
                    }
                } label: {
                    Label(item, systemImage: packed.contains(item) ? "checkmark.circle.fill" : "circle")
                        .font(.body.weight(.medium)).strikethrough(packed.contains(item)).padding(.vertical, 9)
                }.listRowBackground(Color.paper)
            }
            Button { path.append(.saved) } label: {
                Label("Voir mes favoris", systemImage: "heart.fill").primaryButton()
            }.listRowBackground(Color.clear).listRowSeparator(.hidden).padding(.vertical, 18)
        }.listStyle(.plain).scrollContentBackground(.hidden).background(Color.paper)
            .navigationBarTitleDisplayMode(.inline)
    }
}
