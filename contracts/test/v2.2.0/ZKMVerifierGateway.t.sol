// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {ZKMVerifierGateway} from "../../src/ZKMVerifierGateway.sol";
import {IZKMVerifierGatewayErrors} from "../../src/IZKMVerifierGateway.sol";
import {Groth16Verifier} from "../../src/v2.1.0/Groth16Verifier.sol";
import {ZKMVerifier as ZKMVerifierGroth16V2_1_0} from "../../src/v2.1.0/ZKMVerifierGroth16.sol";
import {ZKMVerifier as ZKMVerifierPlonkV2_1_0} from "../../src/v2.1.0/ZKMVerifierPlonk.sol";
import {ZKMVerifier as ZKMVerifierGroth16} from "../../src/v2.2.0/ZKMVerifierGroth16.sol";
import {ZKMVerifier as ZKMVerifierPlonk} from "../../src/v2.2.0/ZKMVerifierPlonk.sol";

/// @notice One gateway serves the Groth16 and the Plonk verifier: each proof is routed by the
/// selector in its first 4 bytes. The fixtures are the ones the verifier tests use.
contract ZKMVerifierGatewayV2_2_0Test is Test {
    struct Fixture {
        bytes32 programVKey;
        bytes publicValues;
        bytes proof;
    }

    Fixture internal groth16;
    Fixture internal plonk;

    address internal owner;
    address internal groth16Verifier;
    address internal plonkVerifier;
    ZKMVerifierGateway internal gateway;

    function setUp() public {
        groth16 = readFixture("/test/v2.2.0/fixtures/groth16-fixture.json");
        plonk = readFixture("/test/v2.2.0/fixtures/plonk-fixture.json");

        owner = makeAddr("owner");
        groth16Verifier = address(new ZKMVerifierGroth16());
        plonkVerifier = address(new ZKMVerifierPlonk());
        gateway = new ZKMVerifierGateway(owner);

        vm.startPrank(owner);
        gateway.addRoute(groth16Verifier);
        gateway.addRoute(plonkVerifier);
        vm.stopPrank();
    }

    function readFixture(string memory file) internal view returns (Fixture memory) {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), file));
        return Fixture({
            programVKey: vm.parseJsonBytes32(json, ".vkey"),
            publicValues: vm.parseJsonBytes(json, ".publicValues"),
            proof: vm.parseJsonBytes(json, ".proof")
        });
    }

    function test_Routes() public view {
        (address verifier, bool frozen) =
            gateway.routes(bytes4(ZKMVerifierGroth16(groth16Verifier).VERIFIER_HASH()));
        assertEq(verifier, groth16Verifier);
        assertFalse(frozen);

        (verifier, frozen) = gateway.routes(bytes4(ZKMVerifierPlonk(plonkVerifier).VERIFIER_HASH()));
        assertEq(verifier, plonkVerifier);
        assertFalse(frozen);
    }

    function test_VerifyProof_Groth16() public view {
        gateway.verifyProof(groth16.programVKey, groth16.publicValues, groth16.proof);
    }

    function test_VerifyProof_Plonk() public view {
        gateway.verifyProof(plonk.programVKey, plonk.publicValues, plonk.proof);
    }

    /// @notice Freezing one proof system's route leaves the other one working.
    function test_FreezeRoute_OnlyAffectsThatProofSystem() public {
        bytes4 groth16Selector = bytes4(ZKMVerifierGroth16(groth16Verifier).VERIFIER_HASH());
        vm.prank(owner);
        gateway.freezeRoute(groth16Selector);

        vm.expectRevert(
            abi.encodeWithSelector(
                IZKMVerifierGatewayErrors.RouteIsFrozen.selector, groth16Selector
            )
        );
        gateway.verifyProof(groth16.programVKey, groth16.publicValues, groth16.proof);

        gateway.verifyProof(plonk.programVKey, plonk.publicValues, plonk.proof);
    }

    /// @notice v2.1.0 and v2.2.0 share their Groth16 and Plonk keys and so their selectors: one
    /// gateway cannot route both.
    function test_RevertAddRoute_OfV2_1_0() public {
        address[2] memory others =
            [address(new ZKMVerifierGroth16V2_1_0()), address(new ZKMVerifierPlonkV2_1_0())];
        address[2] memory routed = [groth16Verifier, plonkVerifier];
        vm.startPrank(owner);
        for (uint256 i = 0; i < 2; i++) {
            vm.expectRevert(
                abi.encodeWithSelector(
                    IZKMVerifierGatewayErrors.RouteAlreadyExists.selector, routed[i]
                )
            );
            gateway.addRoute(others[i]);
        }
        vm.stopPrank();
    }

    /// @notice A proof of v2.2.0 does not verify with the root of v2.1.0.
    function test_RevertVerifyProof_ByV2_1_0() public {
        address other = address(new ZKMVerifierGroth16V2_1_0());
        vm.expectRevert(Groth16Verifier.ProofInvalid.selector);
        ZKMVerifierGroth16V2_1_0(other)
            .verifyProof(groth16.programVKey, groth16.publicValues, groth16.proof);
    }
}
