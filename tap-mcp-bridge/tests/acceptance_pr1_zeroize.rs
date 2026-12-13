//! Acceptance test for #368: payment data types are wiped on drop.

use tap_mcp_bridge::tap::apc::{BankAccountData, CardData, DigitalWalletData};
use zeroize::ZeroizeOnDrop;

#[test]
fn test_payment_data_types_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<CardData>();
    assert_zeroize_on_drop::<BankAccountData>();
    assert_zeroize_on_drop::<DigitalWalletData>();
}
