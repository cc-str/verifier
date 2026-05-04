import base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

def verify_data(signature_b64, statement, pubkey_path):
    """
    Verifies signatures using either OpenSSH or PEM public keys.
    """
    try:
        with open(pubkey_path, "rb") as key_file:
            key_data = key_file.read().strip()
            
            # Attempt to load as OpenSSH first (matches your user1.pub)
            try:
                public_key = serialization.load_ssh_public_key(key_data)
            except (ValueError, TypeError):
                # Fallback to standard PEM format
                public_key = serialization.load_pem_public_key(key_data)

        # Standard RSA-PSS verification as per assignment requirements
        public_key.verify(
            base64.b64decode(signature_b64),
            statement.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except (InvalidSignature, ValueError, Exception):
        return False

def main():
    pubkey_path = "user1.pub" # Use the verbatim name[cite: 1, 21]
    
    # Combined Data from all sources
    tasks = [
        ("address.signature", "https://pct.edu/ located at 23.185.0.2", "ehS06PnxBSyOcZTCpCrQnNdamfriqdxii7lhVr+pOnYbBmITVM3JXMD9DZeMoXhQQBybkkDv2LnhCB9KakaXJyhwbsGtTTku6SpvA4YhhTsr8S8n4SL9APn3Oearnl/IUx9zo0WbJ1pGbGX5b1zGnI5Qkv/48nL5VUTaOglZV047BoXLdhLU5S4KMbEFSVflckdfCmb0otXA0gtg6hoCuLOxVw+WIKTyCp8I7kCVTbLChgPPMysunc3bs+huGfTT7w6SBtC3kmwpIeZAPPCJnpC9/r/B2tIwOB+GDouxkGbFgAgKBqUrYwPpEmBWS5SP6X3dlnmGkHhKb85tylDZ4FyoP99kQ/zfK0+8nVQiCtsKIrEWBjPIQvPwxU6ah1EtW/XogWFGAT2nK39KaAlP2XaKIeeX1KQ17d01vYStL8aWILBGp/K5sCjtveT1RqpuI5v+LIc8LdyQTm56M9/6r9tolQ12etNOtoBldilLLZghHGonFlb/4YhrbU88"),
        ("data.signature", "{'token':'9f8590e568caf38cf968587ed37560ee'}", "mz278J3j4fhZnDxYIlJiHiF/fYUQKeoIcPw/8zYJ+nEKLiXy/yY9gB9MTTC6torKjTNAiODZYOfJPphR80LkbYczawFLbyZJVQI0bRCo1E9A8V9Ajghf57bcDWt0qaxuUkI/Vn0zBlxSzwjveVHjebYSzFeU2K/7NuW+p6raPPH2HV4kaxm7ojztbQFbo7lZI9A9rYXjOyJiq5iSGPf8ObTBxGWWLV0LLhQ1E1ytzBJVIPC8yWgjhVNMSdpXaBdqwJSVhUm+djR4rW2t+VkEe4SFad8NYZIQSQ60J9mGTU6k+GXDo4SmG7tpdVP9HK5KP3cyXmaepWZVb4YBQF/xwzC2KGWsRLL6tyHTkP2qLW6eexfAtx83h0LS61OF/qqWmlxWS8hfkXN6UomIgUlsVpEgTT17DV/P1Lu+3hZz5P0BXgKWEYwDmLAoOsJkafJf4Oq3dsDzEkvfhoH5kEK3mwZmKF8GI+CP6vrgvSv0Vqg/NKOA9IVX7djeoGXU"),
        ("document.signature", "document1.pdf hash is 13550350a8681c84c861aac2e5b440161c2b33a3e4f302ac680ca5b686de48de", "YNHgMXxIuIlZjFjcJ0W1nunedBAg9khwRf73q9pW/p4V0l/alHoJd54wN8mx8f406FAmXIn1Re0KJyiSBLuEFt4LwY7ws5YsmddVOotQoQepKCYahpLulEK4SZeVQQU0FBAogLJt7krbMGvqUKH6PLWAYPfaFbpvdDR/TXF7C7V4rDvbkzdAJiVeWybypRCF5GREWo/CLMUltw1iY2GhJ4UJZ+yC70DcF42aU8UGPNTZRnBlwZpjStpkXmXPhkHSRSaukxelvCm1hsghssSPGU2v+3VuzpHHibhMXRFA0IG3QD+hB2syIRVEEXpKNdfVHbR44tucwDHR4K9KlP+iPiXi2B1zpgIWn5Vt05bQORCS7/7ktX72p+zS/UEd/1noUItvfozrCUcNyMehvaOopmF1EovsqI7kgKhLDmiGDn46ZxGS9cRYUVrzszhgo/cfSB/60E4/NF/CN51pPmXuVSfnk6KGI+sgS0GSqqF1Uk1pXyK7n2O//kQt9roX"),
        ("gateway.signature", "host ef5e6458-5544-4c92-b40e-c2d1485fd4ce located at 192.168.1.1", "jZYDB9wnB3mcSOMP9bKvHjNUpcn5PnPVauT+nBdEb7bxqhPZQ3bJnVqJrM5nR7kIbJbfKSPLR9LgMcySLxqphDcXim/QnedeP8BCuxKhra/4lMtDvocYusSkdQML1Q/wzRHFQJM4fq3RRaAKG8aBpVWyDaLHY2MCwaeF6zuL53GaNf+UIf0Sdka3KApTo8ooOlyaxDNMeJUJBax+XIf1OeG9hhhlf6iHAAh2N96+UhsbXs5Nm2Bxo4K/VfSi4FNqNakUm2NZgfCcmunV8YWOl89lZX7YlGHgOoZZ596TZX7Vk0arcI+FdAOuiBbqcThVHVSLDOVNR/SfNycU4HbmOYNTZp+JannjPaDXxyTgvpdJuEk9UfIuhuqsNm9SUS5gHVLEIJ+WNQ5J1J0BusVUOmCPm4ZHo+70ONW4fUsFdUXM5ffm+slqB3cwpcL3vJTwJCaWP73rMr/BO7x74vcg+x+U30dMI02CjNGWkLrzKXacSWjFKN8YnJz9EFCg"),
        ("grad.signature", "pcw1 graduated in 2026", "hAfTsx+QZIS5L+tNgz367dOUf08sCOiJQ7XXNWppFYY/dZbFtJB0X5XP6oVE8f72mVY+gvFxl7OiNO04STuN3yhAUqDH2pSe94bRpt2OIJWapzLUfKZJgJltNb0ZFi/XbdNCQJSiWYteUtFCgjwFZMUT/d/cLj57+RLlqbq5+NSkbAPnH75Qcru1khEovGfcty5ILlOKn6b/MhnOhynbu9eY0R5TL5f3lMxcyawoPIlWmdS+j7uKsXem3AfUG+CUk3o/FXeCiOXqSHEgkkrDKUPzvPXV/Mmu59zXTtAgHzrNV1VqZr2hfeXw1IH0w0Sql1FohBQ88qol/a6+7aUe5D17NmmCzAQJApikzH0Kohirc964uwo/t44Kcam+ybm3EmsXak7p8LWBZEbldL+SDOlyENSutvACadYxs4MMUHEO4ecLy8246LicS/NMgYnvrsib3OalfiXGGC68VPDRix0NLfyvRYsmz9Eo9zJSk3cdvjylupF2QSqguqaP"),
        ("pwarner.signature", "user pwarner is awesome", "lkniQeIhddbDu/pUsWQfuDtbFNTXQEHUP8KPaMjvezQBc/gujOX+FXFzwHc1SZxIFzT5fueWUWmkG9k/fFrV3Q9oarqqxJRV04N8fNDZyXZKHzzUg1TG0ayvriKdKnUmSUNKJbMgxedmGpXZSimRS8+CGSfpnMRiDd0cPYvy8IdZ6EPPk1E+CbxeY8ua5ErLd9kITEg6TvcNP3qIQjBu3InS6quIWZoSfk7Luxsj9QXN0hIjHBpyX8mvX0somBP+M1+GUW8YAr7WDRsP45Gulo7xQmaOZn6ItZrHYvftEdsL2e3nlI4hActreYtaY/c/1tXKt49RBl0tmwq7pSnLK0BKpKcdilSsXSItyU/a4mnWnISyA3TVW0ondRwscX5bo2a1q0S/d9Y/L1pXco4Yt0Ym9saW1akyC8KWGKd/k4PEtx9Aj/Ofu3qAOLicvSduwcyeKrglAe4oZxkUbjsiSLjLy5xXpjD/Vsu43UhKFq/HoQ8wrttxNfCBnu7D"),
        ("server.signature", "The server IPv4 is 134.122.125.254", "GDKFEsjkooYc8MdX4x8FIhTZ2lmqf0hJbklargiKn86oe61SFNVRbO6gZLup1ar73R+RwxOY8vwEcR/RdByjSWyxDBxORbaQbogSRSivx/2q9Ve8okB+/jRInlkOZuuB/BmYmwYxhZT5K8h+MevsKTAr0X0wdmipTlrKsObJO0IuuTToJUj/zCXHZpqfQMLeZz0OsATESQRMn5xLJ0ZxAz+cy3/5ce5ylesKnoKMhCs1qqHcb3w60TxiPMjtdltaANEdu7oyk831WnuIV/WC4mp6BXR5n2k+mdaB6imd3s06DpmEc//96O6UWQU44x0Ed2N2BkxdYsYnuU/OcQdW+PsoH5FpMk+aFdcfMnzV0BtjmLmmE2aFEbyQmAXZJRD38f7MDQ65WyvOJ/GID1CG8pnICw9LimB6mVQ18Pof/4S4VnYUcRr7mqfh6AiIKYP4BqyHxtwQGMcFA82A73Pl8zvZYJdcx782/5IMfbR06H5GwYKmsgGaIPKEkaqx"),
        ("source.signature", "sourcecode hashes to b1851df4c62f0ed4af3d452f2b3225fdd786e343203f9d9780bcf1b40b0976f3", "FP7Uve8jU1aG2qPnkmmTV1DQixZ1ehF2xZNE8/+yYkqMXskGc7SnbOE35rS++4M6KpGKE5RxkDPPk7wa/U1U8LfeXu3tnNeRtpm5lOwohr1QzobHyaqUPRcwp8yhGYPR9HbEesK64Y9XxUYqzF2uBBsfz3mNCj8KT8O2LJZQav2fH0B1IGIEx1vhbAh5hkXBZyeTAiClvr7no624GSzAk+dsYp4DQOV9kTVxHJgimJomMxyClWB10toMd4YQ+saD2F8YBH2UvTCMkHRMn5kTxTE1/ixg/+Fi9fdLJP/fk0xvGCMn11h/jPLykbtygV27kwkqF+e97CLs7N3sxImDRHiHvjoo723pfGnpte7yPPYXS/5MukF5wfQxCtooLmnJsaLQP9WeMEEuHNJq/Hp9H9n0D2gm+3CElFDu+Iq5dE7p6ZO/9vQdeJZM/l8uj+iz2IAiobrf0YXEj0dq8gQNgE/I6CK1tbQY/bjakY3RMtZYQw5hobVjeTcn823m"),
        ("statement.signature", "client1 speaks for user1", "Xog3npTiqGPeINXg/SbhhCSeTe/Nv4GKWYimL6rtrXua4zhBeN2Buie/CVrLLpyosx8BST05q6TcQnRXLCdx5vP9MVnQWp4sHvvi/rMiXVnflZ+4NZF4Unbi8DOvjvgKkN2a4J12AQXhGIFKXtBerZFvC7qCydOH7V8NyGWOkaShV1xhCjh/DGepoeT9/8AwYOkdsg1Vb4HO0UR0z/k/uhsF+RO0jtuRrQlM+UoV1yjJUrDC0DXslsyOSWEWozDupKVOsZVx5p33GTpe8N16EhOfd4CVoDHk9KkjHO3bUAEeuX6LW+OMbCQbWGTgPd099MYORl7At7DROBo6QerxlPZfUX52asnucPbtOXE6UG2STi/L0X557Lbz1Q0j7n61431pUlpisnM9WZpGV8N363t8gAwOBawSJl8zpZh9d9d+GLtoCwdUAIItXuSYqTypPgvTmtjDhllqwiW7vlzPYvVc/j0cjDYecrV9YU50Ezb7iVVsoWBnqEW2L5p6"),
        ("time.signature", "This expires on 2026/05/10", "Q6d8esWMWCx4vMGzyONa19XLVdB+1JbdOnDeF5vG38QBSmPr4i4IDfs7Q7WfKtiVCs8AE/aHqA14YQ6r39f1KS8zomIHX9H5WwUViViQXDKHQ4zUwsorJ09N1rAYQyD9yWPVeLS8Z5HWfmXfm3vZcbJ0yKCV9lTLj0w62k7ju1dlSl/AEz4+nR3ChNpNC9L7sFPLIgue3NiCvyldeNvtq6OLI6fbHqdyta1f92CJcwqmDumNZ90AebA+7ABO1/nsi8cRitsKfL5xeObaRDIE8r3GRVgRz78+lPwnMaQsZza9RAlx8eHCVpj5Z8IvCwXSHkuWOSTN9PybkRBEaTcDwoymt1NwUgnDcubPdgUmNDdUms98FXS5FNpwDXSJqFskA9LP/x/gR0/3S5R9D2aTA0cx/MwApOAVY2Az40h+W6m2Ov2jbXCbNPeaV5xd46BUhFFZekfKYnLYyG8oRr41Zi34ehCCYxFoNA09f17HhdEK2zKEw3UqKmnjal73")
    ]

    print("--- Cryptographic Audit ---")
    for sig_file, statement, signature in tasks:
        is_valid = verify_data(signature, statement, pubkey_path)
        status = "PASS" if is_valid else "FAIL (FORGERY)"
        print(f"File: {sig_file:20} | Status: {status}")

if __name__ == "__main__":
    main()