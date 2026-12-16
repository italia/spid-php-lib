<?php

declare(strict_types=1);

use Italia\Spid\Spid\Saml\SignatureUtils;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

require_once __DIR__ . '/SamlFixture.php';

/**
 * Regression tests for the allowlist of XML signature algorithms (CWE-327, CWE-347).
 *
 * The algorithm of an XML signature is named by the message itself. Without an
 * allowlist the library would hand whatever the sender picked to xmlseclibs:
 *
 * - HMAC-SHA1, a symmetric algorithm, for which the key the library loads, the
 *   Identity Provider certificate, is a public value (the RSA/HMAC confusion of
 *   GHSA-m5mw-mr39-66vp). Such a signature never validated, but only because
 *   xmlseclibs 3.x answers true for a matching HMAC and validateXmlSignature()
 *   compares the result with the integer 1: a side effect, not a check.
 * - RSA-SHA1, which did validate.
 *
 * Each test signs an otherwise valid assertion and only changes the algorithm.
 */
final class SignatureAlgorithmTest extends TestCase
{
    /** @var SamlFixture */
    private static $f;

    public static function setUpBeforeClass(): void
    {
        self::$f = new SamlFixture('spid_sigalg');
        if (session_status() !== PHP_SESSION_ACTIVE) {
            @session_start();
        }
    }

    public static function tearDownAfterClass(): void
    {
        self::$f->cleanUp();
    }

    protected function tearDown(): void
    {
        $_SESSION = [];
        unset($_POST['SAMLResponse']);
    }

    // Signs the assertion like SignatureUtils::signXml() does, with the signature
    // algorithm and key of the caller's choosing.
    private function signedAssertionWith(XMLSecurityKey $key, array $overrides = []): string
    {
        $dom = new \DOMDocument();
        $dom->loadXML(self::$f->assertionXml($overrides));
        $root = $dom->documentElement;

        $dsig = new XMLSecurityDSig();
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReferenceList(
            [$root],
            XMLSecurityDSig::SHA256,
            ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N],
            ['id_name' => 'ID', 'overwrite' => false]
        );
        $dsig->sign($key);
        $dsig->add509Cert(file_get_contents(self::$f->idpCert), true);
        // Right after the Issuer, where the SAML schema wants the signature.
        $dsig->insertSignature($root, $root->firstChild->nextSibling);

        return $dom->saveXML($root);
    }

    private function idpKey(string $algorithm): XMLSecurityKey
    {
        $key = new XMLSecurityKey($algorithm, ['type' => 'private']);
        $key->loadKey(self::$f->idpKey, true);
        return $key;
    }

    private function signatureNode(string $assertion): \DOMElement
    {
        $dom = new \DOMDocument();
        $dom->loadXML($assertion);
        return $dom->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Signature')->item(0);
    }

    private function assertRejected(string $assertion, string $why): void
    {
        $this->assertFalse(
            SignatureUtils::validateXmlSignature(
                $this->signatureNode($assertion),
                file_get_contents(self::$f->idpCert)
            ),
            $why
        );

        try {
            $authenticated = self::$f->post(self::$f->loginSession(), self::$f->response($assertion));
        } catch (\Exception $e) {
            $authenticated = false;
        }
        $this->assertFalse($authenticated, $why);
        $this->assertArrayNotHasKey('spidSession', $_SESSION, 'A rejected response must not create a session');
    }

    /**
     * @dataProvider acceptedAlgorithms
     */
    public function testRsaWithSha2IsAccepted(string $algorithm): void
    {
        $assertion = $this->signedAssertionWith($this->idpKey($algorithm));

        $this->assertTrue(
            SignatureUtils::validateXmlSignature(
                $this->signatureNode($assertion),
                file_get_contents(self::$f->idpCert)
            )
        );
        $this->assertTrue(self::$f->post(self::$f->loginSession(), self::$f->response($assertion)));
        $this->assertSame('REAL-USER-FISCAL-CODE', $_SESSION['spidSession']['attributes']['fiscalNumber']);
    }

    public function acceptedAlgorithms(): array
    {
        return [
            'RSA-SHA256' => [XMLSecurityKey::RSA_SHA256],
            'RSA-SHA384' => [XMLSecurityKey::RSA_SHA384],
            'RSA-SHA512' => [XMLSecurityKey::RSA_SHA512],
        ];
    }

    // A signature the Identity Provider really made, with its own private key:
    // nothing is forged here, only the digest is the deprecated SHA-1.
    public function testRsaSha1IsRejected(): void
    {
        $assertion = $this->signedAssertionWith($this->idpKey(XMLSecurityKey::RSA_SHA1));

        $this->assertRejected($assertion, 'RSA-SHA1 is below the SHA-256 minimum of the SPID technical rules');
    }

    // The RSA/HMAC confusion: the "signature" is an HMAC keyed with the Identity
    // Provider certificate, which is published in the metadata. It needs no private
    // key at all, so it must be refused whatever the HMAC turns out to be.
    public function testHmacSha1KeyedWithTheIdpCertificateIsRejected(): void
    {
        $key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
        // The exact bytes validateXmlSignature() would end up using as the secret.
        $verifierKey = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
        $verifierKey->loadKey(file_get_contents(self::$f->idpCert), false, true);
        $key->loadKey($verifierKey->key);

        $assertion = $this->signedAssertionWith($key, ['fiscalNumber' => 'FORGED-FISCAL-CODE']);

        $this->assertRejected($assertion, 'HMAC is not a signature algorithm an Identity Provider can use');
    }

    public function testAllowlistMatchesTheRedirectBinding(): void
    {
        $this->assertSame(
            array_keys(\Italia\Spid\Spid\Saml\In\BaseResponse::REDIRECT_SIGNATURE_ALGOS),
            SignatureUtils::XML_SIGNATURE_ALGOS,
            'The XML and the HTTP-Redirect signature allowlists must not drift apart'
        );
    }
}
