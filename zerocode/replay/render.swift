import AppKit
import Foundation
import CoreGraphics
import CoreText

struct RGB: Hashable {
    let r, g, b: Int
    init(_ r:Int,_ g:Int,_ b:Int) { self.r = r; self.g = g; self.b = b }
    var cg:CGColor { CGColor(srgbRed: CGFloat(r)/255,green:CGFloat(g)/255,blue:CGFloat(b)/255,alpha:1) }
}
let dark = RGB(8,14,24)
let light = RGB(220,240,255)
let sky = RGB(100,200,255)
let muted = RGB(136,174,203)
let ink = RGB(14,24,39)
let palette = [RGB(0,0,0),RGB(205,0,0),RGB(0,205,0),RGB(205,205,0),RGB(0,0,238),RGB(205,0,205),RGB(0,205,205),RGB(229,229,229),RGB(127,127,127)]
struct Style:Hashable { var foreground = light, background = dark, bold = false }
struct Cell { let token:Character; let style:Style }
func scan(_ input: String) -> [[Cell]] {
    let bytes = Array(input)
    var style = Style(), cells=[[Cell]](), line = [Cell](), i=0
    while i < bytes.count {
        if bytes[i] == "\n" {
            cells.append(line); line=[]; i+=1; continue
        }
        guard bytes[i]=="\u{1b}" else {
            line.append(Cell(token:bytes[i],style:style)); i+=1; continue
        }
        i+=1; precondition(bytes[i]=="["); i+=1
        let start = i
        while bytes[i] != "m" { i+=1 }
        let codes = String(bytes[start..<i]).split(separator:";").map { Int($0)! }
        i+=1
        var j=0
        while j < codes.count {
            let code=codes[j]; j+=1
            switch code {
            case 0: style=Style()
            case 1: style.bold=true
            case 22: style.bold=false
            case 39: style.foreground=light
            case 49: style.background=dark
            case 38,48:
                let format=codes[j]; j+=1
                let color:RGB
                if format == 2 {
                    color=RGB(codes[j],codes[j+1],codes[j+2]); j+=3
                } else {
                    precondition(format==5)
                    color = palette[codes[j]]; j+=1
                }
                if code == 38 { style.foreground=color } else { style.background=color }
            default: fatalError("unexpected SGR \(code)")
            }
        }
    }
    if !line.isEmpty { cells.append(line) }
    return cells
}

func fill(_ ctx: CGContext, _ x: Int, _ y: Int, _ w: Int, _ h: Int,_ rgb:RGB) {
    ctx.setFillColor(rgb.cg)
    ctx.fill(CGRect(x:x,y:y,width:w,height:h))
}

func label(_ ctx:CGContext, text:String, name:String, size:Double, x:Int, y:Int, color:RGB, right:Bool=false) {
    let font=CTFontCreateWithName(name as CFString, size, nil)
    let run=CTLineCreateWithAttributedString(NSAttributedString(string:text,attributes:[NSAttributedString.Key(kCTFontAttributeName as String):font, NSAttributedString.Key(kCTForegroundColorAttributeName as String):color.cg]))
    let width=CTLineGetTypographicBounds(run,nil,nil,nil)
    ctx.textPosition = CGPoint(x:Double(x)-(right ? width : 0),y:Double(y))
    CTLineDraw(run,ctx)
}

struct Stamp:Hashable { let char:Character; let bold:Bool; let color:RGB; let cw:Int }
var glyphs=[Stamp:CTLine]()

func render(_ input:String,_ output:String,_ columns:Int,_ rows:Int,_ cw:Int,_ ch:Int, title:String?=nil, explanation:String?=nil, pos:String?=nil) throws {
    let margin = cw*2, top = title == nil ? 0 : 104, bottom = title == nil ? 0 : 48
    let w=columns*cw+2*margin, h=rows*ch+2*margin+top+bottom
    let ctx=CGContext(data:nil,width:w,height:h,bitsPerComponent:8,bytesPerRow:w*4,space:CGColorSpace(name:CGColorSpace.sRGB)!, bitmapInfo:CGImageAlphaInfo.premultipliedLast.rawValue)!
    ctx.setShouldAntialias(true)
    ctx.setShouldSmoothFonts(false)
    ctx.textMatrix = .identity
    fill(ctx,0,0,w,h,dark)
    let cells = scan(try String(contentsOfFile:input,encoding:.utf8))
    precondition(cells.count==rows,"row mismatch \(input): \(cells.count)")
    func draw(_ cells:[[Cell]], _ offset:Int, _ cw:Int, _ ch:Int) {
    let fontSize=Double(cw)/0.602
    let regular=CTFontCreateWithName("Menlo-Regular" as CFString,fontSize,nil)
    let bold=CTFontCreateWithName("Menlo-Bold" as CFString,fontSize,nil)
    let bottomOffset = Int(round((Double(ch)-Double(CTFontGetAscent(regular))+Double(CTFontGetDescent(regular)))*0.5))
    let lineWidth = max(1, Int(round(Double(cw)/8)))
    for (row,line) in cells.enumerated() {
        precondition(line.count <= columns, "column mismatch \(input): \(line.count)")
        let y = h-top-margin-offset-(row+1)*ch
        for (col,cell) in line.enumerated() {
            let x=margin+col*cw
            if cell.style.background != dark { fill(ctx,x,y,cw,ch,cell.style.background) }
        }
        for (col,cell) in line.enumerated() {
            let x=margin+col*cw
            let kind=cell.token, color=cell.style.foreground
            if kind == " " {continue}
            if kind == "█" { fill(ctx,x,y,cw,ch,color); continue }
            if "─│┌┐└┘".contains(kind) {
                let mx=x+(cw-lineWidth)/2, my=y+(ch-lineWidth)/2
                if "─┐┘".contains(kind) {fill(ctx,x,my,mx+lineWidth-x,lineWidth,color)}
                if "─┌└".contains(kind) {fill(ctx,mx,my,x+cw-mx,lineWidth,color)}
                if "│┌┐".contains(kind) {fill(ctx,mx,y,lineWidth,my+lineWidth-y,color)}
                if "│└┘".contains(kind) {fill(ctx,mx,my,lineWidth,y+ch-my,color)}
                continue
            }
            let key=Stamp(char:kind,bold:cell.style.bold,color:color,cw:cw)
            if glyphs[key]==nil {
                let font=cell.style.bold ? bold : regular
                let s=NSAttributedString(string:String(kind),attributes:[NSAttributedString.Key(kCTFontAttributeName as String):font, NSAttributedString.Key(kCTForegroundColorAttributeName as String):color.cg])
                glyphs[key]=CTLineCreateWithAttributedString(s)
            }
            let glyph=glyphs[key]!
            let width=CTLineGetTypographicBounds(glyph,nil,nil,nil)
            ctx.textPosition=CGPoint(x:Double(x)+round((Double(cw)-width)*0.5),y:Double(y+bottomOffset))
            CTLineDraw(glyph,ctx)
        }
    }
    }
    if title != nil && input.hasSuffix("10-requests.ansi") {
        let chat = try String(contentsOfFile:input.replacingOccurrences(of:"10-requests.ansi",with:"09-after.ansi"), encoding:.utf8)
        draw(Array(scan(chat).prefix(11)),0,cw,ch)
        let mark=h-top-margin-235
        fill(ctx,0,mark-40,w,46,ink)
        label(ctx,text:"cat requests.json",name:"Menlo-Bold",size:21,x:margin,y:mark-24,color:sky)
        label(ctx,text:"Loopback provider log",name:"HelveticaNeue-Medium",size:19,x:w-margin,y:mark-24,color:muted,right:true)
        draw(Array(cells.prefix(10)),300,18,36)
    } else {
        draw(cells,0,cw,ch)
    }
    if let title, let explanation, let pos {
        fill(ctx,0,h-top,w,top,ink)
        fill(ctx,0,h-top,w,1,RGB(49,79,104))
        label(ctx,text:title,name:"HelveticaNeue-Bold",size:32,x:margin,y:h-42,color:light)
        label(ctx,text:explanation,name:"HelveticaNeue",size:21,x:margin,y:h-78,color:muted)
        label(ctx,text:pos,name:"Menlo-Bold",size:19,x:w-margin,y:h-40,color:sky,right:true)
        fill(ctx,0,0,w,bottom,ink)
        fill(ctx,0,bottom-1,w,1,RGB(49,79,104))
        label(ctx,text:"ZeroCode   /   ANSI replay",name:"HelveticaNeue-Medium",size:18,x:margin,y:17,color:sky)
        label(ctx,text:"\(revision)    ·    108 × 36    ·    Loopback providers",name:"Menlo",size:16,x:w-margin,y:17,color:muted,right:true)
    }
    let image = ctx.makeImage()!
    let rep = NSBitmapImageRep(cgImage:image)
    let bytes=rep.representation(using:.png,properties:[:])!
    try bytes.write(to:URL(fileURLWithPath:output))
}
let frames=[
("04-editor","Open the provider registry","The V4 test setup has been loaded into the V5 editor."),
("04-draft","Edit the model for openai.new","The model is now new-edited. The editor still shows pending changes."),
("04-saved","Save the registry with Ctrl+S","ZeroCode confirms the save. A separate status reports whether it has taken effect."),
("04-reopened","Reopen the saved entry","The edited model is present. The status line shows the daemon reload notice."),
("04-masked","Check the connection settings","The API key is masked in the editor."),
("06-before","Ask Research for a first reply","The first provider returns “Loopback reply from old.”"),
("06-command","Enter /model-provider","This command selects a model for the current conversation."),
("07-picked","Choose openai.new","The picker highlights the named model before confirmation."),
("08-switched","Confirm with Enter","The Research session now shows openai.new and new-edited."),
("09-after","Ask again in the same conversation","The second reply identifies new-edited. The earlier reply remains visible."),
("10-requests","Check the two recorded requests","The test endpoints logged the old model first, then new-edited.")
]
let fm=FileManager.default
let input=CommandLine.arguments[1]
let output=CommandLine.arguments[2]
let compact=CommandLine.arguments[3]=="compact"
let revision=CommandLine.arguments[4]
try fm.createDirectory(atPath:output,withIntermediateDirectories:true)
for (index,frame) in frames.enumerated() {
    let src = input+"/"+frame.0+".ansi"
    let p = output+"/"+frame.0+".png"
    try render(src,p,compact ? 108 : 160,compact ? 36 : 50,compact ? 16 : 14,compact ? 30 : 26)
    if compact {
        let count = String(format:"%02d / %02d",index+1,frames.count)
        try render(src,output+String(format:"/frame-%02d.png",index+1),108,36,10,20,title:frame.1,explanation:frame.2,pos:count)
    }
    print(frame.0)
}
