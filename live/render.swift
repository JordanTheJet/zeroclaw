import AppKit
import ImageIO
import UniformTypeIdentifiers

// Typeset the observed events from record.py. This is a test replay, not product UI.
struct Event: Decodable {
    let t: Double
    let event: String
    let model, name, tool, outcome: String?
    let exit, busy_error, revision, calls, results, existing_sessions: Int?
    let seconds: Double?
    let local, primary: [String]?
    let same_socket, new_connection, daemon_running, completed: Bool?
}
struct Trace: Decodable {
    let revision, command, mode, assertions: String
    let events: [Event]
    var sha: String { String(revision.prefix(10)) }
    func event(_ key: String, _ index: Int = 0) -> Event {
        events.filter { $0.event == key }[index]
    }
    var elapsed: String { String(format: "%.2f s", event("joint").seconds!) }
    var next: Event { event("next_reply") }
    var wire: String { next.local!.isEmpty ? "none" : next.local!.joined(separator: ", ") }
    init(file: String) throws {
        self = try JSONDecoder().decode(Self.self, from: Data(contentsOf: URL(fileURLWithPath:file)))
        precondition(assertions == "passed")
        precondition(event("verified").same_socket! && event("verified").new_connection! && event("verified").daemon_running!)
        precondition(event("approved").calls == 1 && event("approved").results == 1)
        precondition(event("sibling").completed! && event("first_reply").completed!)
        precondition(event("sibling").t < event("release").t && event("joint").t < event("release").t)
        precondition(event("joint").local!.isEmpty)
        precondition(event("joint").primary == ["support","old","support"])
    }
}
let live = try Trace(file: "live.json")
let useV4 = CommandLine.arguments.contains("--v4")
let busy = try Trace(file: useV4 ? "v4.json" : "busy.json")
precondition(live.command == busy.command)
precondition(live.event("cli_collected").exit == 0 && busy.event("cli_collected").busy_error == -32002)
precondition(live.event("receipt").outcome == "pending" && live.event("receipt",1).outcome == "applied_live")
precondition(live.event("release").t - live.event("stream").t > 3)
precondition(live.next.local == ["new"] && busy.next.local == [])
precondition(live.next.primary == ["support","old","support","support"])
precondition(busy.next.primary == ["support","old","support","support","old"])

typealias C = CGFloat
let W: C = 896
let bg = 0x0c141f, surface = 0x162534, line = 0x2c4154, text = 0xeaf1fa, soft = 0x9fb4c8
let mint = 0x73ecc3, gold = 0xffca80, blue = 0x86c4ff, purple = 0xcfb0ff
let greenBg = 0x10322e, greenText = 0xaff5dc, amberBg = 0x332c24
func rgb(_ hex: Int) -> NSColor {
    NSColor(srgbRed:C((hex >> 16) & 255)/255, green:C((hex >> 8) & 255)/255, blue:C(hex & 255)/255, alpha:1)
}
func box(_ x:C,_ y:C,_ w:C,_ h:C,_ color:Int,_ radius:C = 0) {
    rgb(color).setFill()
    let rect = NSRect(x:x,y:y,width:w,height:h)
    NSBezierPath(roundedRect:rect,xRadius:radius,yRadius:radius).fill()
}
@discardableResult func label(_ s:String, x:C, y:C, size:C, color:Int = text, bold:Bool = false, sans:Bool = false, right:Bool = false, max:C = W) -> C {
    let weight: NSFont.Weight = bold ? .semibold : .regular
    let font = sans ? NSFont.systemFont(ofSize:size,weight:weight) : NSFont.monospacedSystemFont(ofSize:size,weight:weight)
    let attrs: [NSAttributedString.Key:Any] = [.font:font,.foregroundColor:rgb(color)]
    let string = NSString(string:s)
    let measured = string.size(withAttributes:attrs)
    let origin = right ? x - measured.width : x
    precondition(origin >= 0 && origin + measured.width <= W && measured.width <= max, "Text too wide \(s) \(measured.width)")
    string.draw(at:NSPoint(x:origin,y:y - measured.height/2), withAttributes:attrs)
    return measured.width
}
func picture(_ file:String, height:C, draw:() -> Void) {
    let width = Int(2*W)
    let h = Int(2*height)
    let g = CGContext(data:nil,width:width,height:h,bitsPerComponent:8,bytesPerRow:width*4,
                      space:CGColorSpace(name:CGColorSpace.sRGB)!,bitmapInfo:CGImageAlphaInfo.noneSkipLast.rawValue)!
    g.translateBy(x:0,y:height*2)
    g.scaleBy(x:2,y:-2)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(cgContext:g,flipped:true)
    box(0,0,W,height,bg)
    draw()
    NSGraphicsContext.restoreGraphicsState()
    let destination = CGImageDestinationCreateWithURL(URL(fileURLWithPath:file) as CFURL, UTType.png.identifier as CFString, 1, nil)!
    CGImageDestinationAddImage(destination,g.makeImage()!,nil)
    precondition(CGImageDestinationFinalize(destination))
}
func heading(_ title:String, mode:String, right:String) {
    box(0,0,6,54,mint)
    label("ZEROCLAW", x:30,y:27,size:16,color:mint,bold:true)
    label("/  "+mode, x:131,y:27,size:15,color:soft,bold:true)
    label(right, x:866,y:27,size:15,color:soft,right:true)
    box(0,54,W,1,line)
    label(title, x:30,y:91,size:31,bold:true,sans:true)
    box(30,123,836,49,surface,7)
    label("$", x:46,y:147,size:17,color:mint,bold:true)
    label(live.command, x:69,y:147,size:15.9,max:788)
}
let receipt1 = live.event("receipt")
let receipt2 = live.event("receipt",1)
let item = live.event("approved")
let rows: [(Event,String,Int,String)] = [
    (live.event("approval"), "Support A",purple,"\(live.event("approval").tool!) waits for approval"),
    (live.event("stream"), "Research",blue,"Streaming from \(live.event("stream").model!)"),
    (live.event("cli_started"), "CLI",text,"Request openai.new for Research"),
    (live.event("sibling"),"Support B",purple,"Second session completes a turn"),
    (live.event("joint"),"CLI",text,"Exit \(live.event("cli_collected").exit!)   ·   edit + Support B in \(live.elapsed)"),
    (receipt1,"Research",blue,"Revision \(receipt1.revision!)   ·   \(receipt1.outcome!)"),
    (live.event("release"),"Test",soft,"Release old stream past the 3 s limit"),
    (live.event("first_reply"),"Research",blue,"First turn finished on \(live.event("first_reply").model!)"),
    (item,"Support A",purple,"\(item.name!) approved   ·   \(item.calls!) call, \(item.results!) result"),
    (receipt2,"Research",blue,"Revision \(receipt2.revision!)   ·   \(receipt2.outcome!)"),
    (live.next,"Research",mint,"Next turn answered by \(live.next.model!)")
]
for n in 1...(rows.count+1) {
    let done = n > rows.count
    let path = "frame-"+String(format:"%02d",n)+".png"
    picture(path,height:710) {
        heading("Change Research’s model for its next turn",mode:"CLI + RPC TEST REPLAY",right:live.sha+"   /   loopback")
        label("ELAPSED", x:36,y:203,size:14,color:soft,bold:true)
        label("SOURCE", x:164,y:203,size:14,color:soft,bold:true)
        label("OBSERVED EVENT", x:315,y:203,size:14,color:soft,bold:true)
        label("Paced for reading", x:859,y:203,size:14,color:soft,right:true)
        box(30,221,836,1,line)
        for (i,row) in rows.enumerated() where i < n {
            let y:C = 244 + C(i) * 33
            let (event,source,color,message) = row
            let result = i == 9 || i == 10
            if i == 5 || result {
                box(30,y-15.5,836,31,i==5 ? amberBg : greenBg,4)
            }
            if i == n - 1 { box(16,y-11,4,22,mint,2) }
            label(String(format:"%.3f s",event.t), x:36,y:y,size:17,color:soft,max:120)
            label(source,x:164,y:y,size:17.5,color:color,bold:true,max:145)
            label(message,x:315,y:y,size:17.5,color:i == 5 ? gold : (result ? mint : text),bold:i == 5 || result,max:543)
        }
        box(30,596,836,1,line)
        if n >= rows.count {
            label("Provider requests", x:36,y:621,size:15.8,color:soft,bold:true)
            label("primary  "+live.next.primary!.joined(separator:" · "), x:234,y:621,size:15.6,max:463)
            label("local  "+live.wire, x:860,y:621,size:15.6,color:mint,bold:true,right:true)
        }
        box(30,648,836,44,done ? greenBg : surface,6)
        if done {
            label("PASS", x:45,y:670,size:18,color:mint,bold:true)
            label("Same daemon epoch and socket   ·   \(live.event("verified").existing_sessions!) sessions stayed open", x:131,y:670,size:17.4,color:greenText,bold:true,max:713)
        } else {
            label("REPLAY", x:45,y:670,size:16,color:soft,bold:true)
            label("Two agents   /   three sessions   /   two loopback providers", x:131,y:670,size:16.4,color:soft)
        }
    }
}
picture(useV4 ? "v4-comparison.png" : "registry-comparison.png",height:620) {
    heading("The same edit during an open stream",mode:"CLI + RPC TEST RESULTS",right:"Two loopback providers")
    let x1:C = 318, x2:C = 598
    label("OBSERVATION",x:34,y:209,size:14,color:soft,bold:true)
    label(useV4 ? "V4 UPSTREAM" : "V5 REGISTRY ONLY",x:x1,y:209,size:14,color:gold,bold:true)
    label("WITH LIVE SWITCH",x:x2,y:209,size:14,color:mint,bold:true)
    let data:[(String,String,String)] = [
        ("Source revision",busy.sha,live.sha),
        ("CLI response","Busy  ·  \(busy.event("cli_collected").busy_error!)","Saved  ·  exit \(live.event("cli_collected").exit!)"),
        ("Edit + Support B",busy.elapsed,live.elapsed),
        ("Original turn",busy.event("first_reply").model!,live.event("first_reply").model!),
        ("Next turn",busy.next.model!,live.next.model!),
        ("Local requests","\(busy.next.local!.count)","\(live.next.local!.count)  ·  \(live.wire)"),
        ("Approved file read","\(busy.event("approved").results!) result","\(live.event("approved").results!) result"),
        ("Daemon and socket","Unchanged","Unchanged")
    ]
    for (i,row) in data.enumerated() {
        let y = C(i)*39+248
        box(30,y-20,836,1,line)
        if i == 1 || i == 4 {
            box(x1-10,y-16,250,32,amberBg,4)
            box(x2-10,y-16,273,32,greenBg,4)
        }
        label(row.0,x:34,y:y,size:17,color:soft,max:267)
        label(row.1,x:x1,y:y,size:17.5,color:i==1 || i==4 ? gold : text,bold:i==1 || i==4,max:230)
        label(row.2,x:x2,y:y,size:17.5,color:i==1 || i==4 ? mint : text,bold:i==1 || i==4,max:250)
    }
    box(30,542,836,1,line)
    label("Both builds loaded the same V4 fixture. Support A was waiting for approval to read a file.",x:34,y:566,size:16,color:text,sans:true)
    label("Time includes the CLI and a second Support session. One recorded run per build.",x:34,y:590,size:16,color:soft,sans:true)
}
