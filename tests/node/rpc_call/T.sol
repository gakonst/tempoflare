// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 { function balanceOf(address) external view returns (uint256); function transfer(address, uint256) external returns (bool); }

contract T {
    uint256 public x = 7;
    mapping(address => uint256) public m;
    string public name = "tempolang";
    error Custom(uint256 a, address b);
    event E(uint256 v);

    function answer() external pure returns (uint256) { return 42; }
    function add(uint256 a, uint256 b) external pure returns (uint256) { return a + b; }
    function sub(uint256 a, uint256 b) external pure returns (uint256) { return a - b; }
    function div(uint256 a, uint256 b) external pure returns (uint256) { return a / b; }
    function nope() external pure { revert("nope"); }
    function bare() external pure { revert(); }
    function custom() external view { revert Custom(5, msg.sender); }
    function longReason() external pure { revert("a reason string longer than thirty-two bytes, with \"quotes\" and \\ slashes"); }
    function assertFail() external pure { assert(false); }
    function setX(uint256 v) external { x = v; emit E(v); }
    function clearX() external { x = 0; }
    function put(address k, uint256 v) external { m[k] = v; }
    function burn(uint256 n) external view returns (uint256 s) { for (uint256 i = 0; i < n; i++) { s += uint256(keccak256(abi.encode(i, s))); } }
    function loop() external pure { while (true) {} }
    function bal(address token, address who) external view returns (uint256) { return IERC20(token).balanceOf(who); }
    function pay(address token, address to, uint256 a) external returns (bool) { return IERC20(token).transfer(to, a); }
    function sender() external view returns (address, address, uint256, uint256) { return (msg.sender, tx.origin, block.number, block.basefee); }
    function gasInfo() external view returns (uint256, uint256, uint256) { return (gasleft(), tx.gasprice, block.gaslimit); }
    function selfCall(uint256 n) external view returns (uint256) { return this.burn(n); }
    function raw(bytes calldata d) external pure { assembly { let p := mload(0x40) calldatacopy(p, d.offset, d.length) revert(p, d.length) } }
    function returnBig(uint256 n) external pure returns (bytes memory b) { b = new bytes(n); for (uint256 i = 0; i < n; i++) b[i] = bytes1(uint8(i)); }
}
