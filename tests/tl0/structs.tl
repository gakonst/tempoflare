// expect: exit 0
// expect: stdout "4950\n14850\n4950\n259\n"

var obuf: [u8; 32];
fn print(v: u64) -> u64 {
    let n = 0;
    let t = v;
    while 1 fuel 21 {
        n = n + 1;
        t = t / 10;
        if t == 0 { break; }
    }
    let i = n;
    while i > 0 fuel 21 {
        i = i - 1;
        obuf[i] = '0' + v % 10;
        v = v / 10;
    }
    obuf[n] = '\n';
    write(1, obuf, 0, n + 1);
    return 0;
}

struct Point { x: u64, y: u64, tag: u8, }
struct Seg { a: Point, b: Point, }
var pts: [Point; 100];
var seg: Seg;
var grid: [[u8; 10]; 10];
fn main() -> u64 {
    let i = 0;
    while i < 100 fuel 100 {
        pts[i].x = i;
        pts[i].y = i * 3;
        pts[i].tag = i % 256;
        i = i + 1;
    }
    seg.a.x = 5;
    seg.b.y = 9;
    grid[3][4] = 200;
    let sx = 0;
    let sy = 0;
    let st = 0;
    i = 0;
    while i < 100 fuel 100 { sx = sx + pts[i].x; sy = sy + pts[i].y; st = st + pts[i].tag; i = i + 1; }
    print(sx);
    print(sy);
    print(st);
    print(seg.a.x * 10 + seg.b.y + seg.a.y + grid[3][4] + grid[4][3]);
    return 0;
}
@legacy;
