// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title 通用 ERC20 智能合约（带扩展功能）
 * @dev 基于 OpenZeppelin 安全库（行业标准），包含：
 * - ERC20 核心功能（转账、授权、余额查询）
 * - 所有者权限控制（Ownable）
 * - 紧急暂停机制（Pausable）
 * - 转账限额（防大额异常转账）
 * - 黑洞地址防护（禁止向无效地址转账）
 */
import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/security/Pausable.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";

contract UniversalERC20 is ERC20, Ownable, Pausable, ReentrancyGuard {
    // ======== 核心配置 ========
    uint256 public constant MAX_TRANSFER_AMOUNT = 10000 * 10 **18; // 单笔最大转账限额（1万枚）
    address public constant BLACK_HOLE = address(0x000000000000000000000000000000000000dEaD); // 黑洞地址

    // ======== 事件 ========
    event TransferLimitUpdated(uint256 newLimit); // 转账限额更新事件
    event ContractUnpausedByOwner(address owner); // 合约解除暂停事件

    // ======== 构造函数（部署时初始化） ========
    /**
     * @param name 代币名称（如 "Universal Token"）
     * @param symbol 代币符号（如 "UTK"）
     * @param initialSupply 初始发行量（单位：枚，自动乘以 18 位小数）
     */
    constructor(
        string memory name,
        string memory symbol,
        uint256 initialSupply
    ) ERC20(name, symbol) Ownable(msg.sender) {
        // 初始代币 mint 给合约部署者
        uint256 supplyWithDecimals = initialSupply * 10 **decimals();
        _mint(msg.sender, supplyWithDecimals);
    }

    // ======== 核心功能重写（增强安全） ========
    /**
     * @dev 重写转账函数：添加限额、黑洞防护、暂停检查
     */
    function transfer(address to, uint256 amount)
        public
        override
        whenNotPaused
        nonReentrant
        returns (bool)
    {
        _validateTransfer(to, amount);
        return super.transfer(to, amount);
    }

    /**
     * @dev 重写授权转账函数：添加限额、黑洞防护、暂停检查
     */
    function transferFrom(
        address from,
        address to,
        uint256 amount
    ) public override whenNotPaused nonReentrant returns (bool) {
        _validateTransfer(to, amount);
        return super.transferFrom(from, to, amount);
    }

    // ======== 所有者专属功能（权限控制） ========
    /**
     * @dev 暂停合约（紧急情况使用，禁止转账/授权）
     */
    function pause() external onlyOwner {
        _pause();
    }

    /**
     * @dev 解除暂停（仅所有者可操作）
     */
    function unpause() external onlyOwner {
        _unpause();
        emit ContractUnpausedByOwner(msg.sender);
    }

    /**
     * @dev 更新单笔转账限额（仅所有者可操作）
     */
    function updateTransferLimit(uint256 newLimit) external onlyOwner {
        require(newLimit > 0, "Limit cannot be zero");
        require(newLimit <= 100000 * 10 **18, "Limit too large"); // 最大上限 10 万枚
        MAX_TRANSFER_AMOUNT = newLimit;
        emit TransferLimitUpdated(newLimit);
    }

    /**
     * @dev 销毁指定数量的代币（仅所有者可操作，减少总供给）
     */
    function burn(uint256 amount) external onlyOwner {
        _burn(msg.sender, amount);
    }

    // ======== 内部辅助函数（安全校验） ========
    /**
     * @dev 转账前安全校验：禁止黑洞地址、限额检查
     */
    function _validateTransfer(address to, uint256 amount) internal view {
        require(to != address(0), "Cannot transfer to zero address");
        require(to != BLACK_HOLE, "Cannot transfer to black hole");
        require(amount <= MAX_TRANSFER_AMOUNT, "Transfer amount exceeds limit");
    }
}