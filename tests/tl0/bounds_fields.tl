// expect: exit 59
// Field addresses folded into element loads and stores.
struct P { x: u64, y: u8, z: u64 }
var p: [P; 3];
var q: P;
fn main() -> u64 {
    let i = 0;
    while i < 3 fuel 4 { p[i].x = i; p[i].y = i + 10; p[i].z = i * 2; i = i + 1; }
    q.x = 5; q.y = 6; q.z = p[2].z + q.x;
    let j = 2;
    return p[j].x + p[j].y + p[j].z + p[1].y + q.x + q.y + q.z + p[0].y;
}
@legacy;
