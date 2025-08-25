use ark_ff::{BigInt, BigInteger, FftField, Field, FpConfig, PrimeField, Zero};
use ark_std::{One, UniformRand};
use ark_test_curves::bls12_381::Fq as F;

// Now we'll use the prime field underlying the BLS12-381 G1 curve.

fn main() {
    // generate secret key
    let c = F::rand(&mut ark_std::test_rng());

    // strings to be transferred via oblivious transfer
    let s_0 = F::from(5);
    let s_1 = F::from(10);

    // this being 0 or 1 decides, wether string s_0 or s_1 will be transferred
    let i = 0;

    // the public key will be to used to get an enrypted value, the secret key will be used to decrypt
    let (sk_0, pk_0) = generate_keys(0, c).unwrap();

    // checks the generated public key has integrity
    assert_eq!(pk_0.b_0 * pk_0.b_1, c);

    let ((alpha_0, alpha_1), (r_0, r_1)) = encrypt_to_public_key(&s_0, &s_1, &F::GENERATOR, &pk_0);

    // since i is 0, we know we can only find s_0, we will alpha_0.pow(x_i), to find gamma_0, which helps decrypt s_0 from r_0

    let gamma_0 = alpha_0.pow(sk_0.x_i.into_bigint());

    let s_0_decrypted = r_0 - gamma_0;

    println!("oblivious transfer succesful for string s_0");
    assert_eq!(s_0, s_0_decrypted);

    println!("sk_0: {:?}, {:?}", sk_0.i, sk_0.x_i);
    println!("pk_0: {:?}, {:?}", pk_0.b_0, pk_0.b_1);
}

pub struct SecretKey {
    i: u8,
    x_i: F,
}

pub struct PublicKey {
    b_0: F,
    b_1: F,
}

fn generate_keys(i: u8, c: F) -> Result<(SecretKey, PublicKey), String> {
    if i > 1 {
        return Err(format!("i must be 0 or 1"));
    }

    // generate secret key

    let mut rng = ark_std::test_rng();
    let x_i = F::rand(&mut rng);

    let g = F::GENERATOR;

    let b_i = g.pow(x_i.into_bigint());
    let b_i_minus_1 = c * (g.pow(x_i.into_bigint())).inverse().unwrap();

    let (b_0, b_1) = if i == 0 {
        (b_i, b_i_minus_1)
    } else {
        (b_i_minus_1, b_i)
    };

    Ok((SecretKey { i, x_i }, PublicKey { b_0, b_1 }))
}

fn encrypt_to_public_key(s_0: &F, s_1: &F, g: &F, pk: &PublicKey) -> ((F, F), (F, F)) {
    let mut rng = ark_std::test_rng();

    let y_0 = F::rand(&mut rng);
    let y_1 = F::rand(&mut rng);

    let alpha_0 = g.pow(y_0.into_bigint());
    let alpha_1 = g.pow(y_1.into_bigint());

    let gamma_0 = pk.b_0.pow(y_0.into_bigint());
    let gamma_1 = pk.b_1.pow(y_1.into_bigint());

    // Here, addition is equivalent to the process of doing a XOR
    let r_0 = *s_0 + gamma_0;
    let r_1 = *s_1 + gamma_1;

    ((alpha_0, alpha_1), (r_0, r_1))
}
