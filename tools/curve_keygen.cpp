/* SPDX-License-Identifier: MPL-2.0 */

#include <stdlib.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <zmq.h>

static int generate_curve2 ()
{
    char public_key[1521];
    char secret_key[41];
    if (zmq_curve2_keypair (public_key, secret_key)) {
        if (zmq_errno () == ENOTSUP)
            puts ("To generate CURVE2 keys, please install libsodium 1.0.22 or "
                  "newer and then rebuild libzmq with CURVE2 enabled.");
        return 1;
    }

    puts ("\n== CURVE2 PUBLIC KEY ==");
    puts (public_key);

    puts ("\n== CURVE2 SECRET KEY ==");
    puts (secret_key);
    return 0;
}

int main (int argc, char *argv[])
{
    if (argc == 2 && strcmp (argv[1], "--curve2") == 0)
        return generate_curve2 ();
    if (argc != 1) {
        printf ("usage: %s [--curve2]\n", argv[0]);
        return 1;
    }

    puts ("This tool generates a CurveZMQ keypair, as two printable strings "
          "you can");
    puts ("use in configuration files or source code. The encoding uses Z85, "
          "which");
    puts (
      "is a base-85 format that is described in 0MQ RFC 32, and which has an");
    puts ("implementation in the z85_codec.h source used by this tool. The "
          "keypair");
    puts (
      "always works with the secret key held by one party and the public key");
    puts ("distributed (securely!) to peers wishing to connect to it.");

    char public_key[41];
    char secret_key[41];
    if (zmq_curve_keypair (public_key, secret_key)) {
        if (zmq_errno () == ENOTSUP)
            puts ("To use curve_keygen, please install libsodium and then "
                  "rebuild libzmq.");
        exit (1);
    }

    puts ("\n== CURVE PUBLIC KEY ==");
    puts (public_key);

    puts ("\n== CURVE SECRET KEY ==");
    puts (secret_key);

    exit (0);
}
