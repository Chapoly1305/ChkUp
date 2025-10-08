from exec_pth_rec.exec_pth_rec import ExecPthRec
from ver_proc_recog.ver_proc_recog import VerProcRecog
from vuln_discov.vuln_discov import VulnDiscov
from vuln_val.vuln_val import VulnVal
from utilities.initialize import Init
import configs.analysis_config as config
from utilities.pth_utils import Utils

import os
import sys
import argparse
import shlex
import subprocess
from pathlib import Path

import logging
for logger_name in logging.Logger.manager.loggerDict:
    logger = logging.getLogger(logger_name)
    logger.setLevel(logging.CRITICAL)

# Setup main logger
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


def validate_paths(input_path, results_path):
    """Validate and normalize input paths"""
    input_path = os.path.abspath(input_path)
    results_path = os.path.abspath(results_path)

    if not os.path.exists(input_path):
        raise ValueError(f"Input path does not exist: {input_path}")

    if not os.path.isdir(input_path):
        raise ValueError(f"Input path is not a directory: {input_path}")

    # Create results directory if it doesn't exist
    os.makedirs(results_path, exist_ok=True)

    return input_path, results_path


def safe_path_quote(path):
    """Safely quote a path for shell commands"""
    return shlex.quote(str(path))


def verify_ghidra_installation():
    """Verify Ghidra installation and paths"""
    ghidra_path = config.HEADLESS_GHIDRA
    if not os.path.exists(ghidra_path):
        logger.error(f"Ghidra not found at: {ghidra_path}")
        return False

    if not os.access(ghidra_path, os.X_OK):
        logger.error(f"Ghidra is not executable: {ghidra_path}")
        return False

    return True


def main(input_path, results_path="./results"):
    try:
        # Validate and normalize paths
        input_path, results_path = validate_paths(input_path, results_path)
        logger.info(f"Input path: {input_path}")
        logger.info(f"Results path: {results_path}")

        # Verify Ghidra installation
        if not verify_ghidra_installation():
            logger.error("Ghidra verification failed. Cannot proceed with analysis.")
            return False

        if not os.path.isdir(input_path):
            logger.error(f"Input path is not a directory: {input_path}")
            return False

        root_paths = Utils.getRoot(input_path)
        if not root_paths:
            logger.error(f"No filesystem root directories found in {input_path}")
            return False

        logger.info(f"Found {len(root_paths)} root directories to analyze")
        num_root = len(root_paths)
        count = 0
        success_count = 0

        for root_path in root_paths:
            if not root_path:
                logger.warning("Empty root path encountered, skipping...")
                continue

            # Normalize and validate root path
            root_path = os.path.abspath(root_path)
            if not os.path.isdir(root_path):
                logger.warning(f"Root path is not a directory: {root_path}, skipping...")
                continue

            try:
                # Update config with properly quoted path
                config.ROOT_PATH = root_path
                logger.info(f"Processing firmware root: {root_path}")

                if num_root > 1 and count > 0:
                    sim_result_path = os.path.join(config.SIM_RESULTS, "results.json")
                    if os.path.exists(sim_result_path):
                        logger.info("Previous results found, breaking...")
                        break
                    # initialize the results folder
                    init = Init(root_path, input_path, results_path, count)
                    init.init_results()
                else:
                    # initialize the results folder
                    init = Init(root_path, input_path, results_path)
                    init.init_results()

                print("\n")
                print("====================================================================")
                print(f"Start analyzing the firmware: {root_path}")

                # Execution path recovery module
                print("--------------------------------------------------------------------")
                print("Start UFG construction...")
                try:
                    exec_pth_rec = ExecPthRec()
                    ufgs = exec_pth_rec.run()
                    print("----Execution path recovery results stored at:", config.UFG_RESULTS)
                    logger.info("UFG construction completed successfully")
                except Exception as e:
                    logger.error(f"UFG construction failed: {str(e)}")
                    print(f"Error in UFG construction: {str(e)}")
                    continue

                # Verification procedure recognition
                print("--------------------------------------------------------------------")
                print("Start verification procedure recognition...")
                try:
                    ver_proc_recog = VerProcRecog()
                    ver_dict = ver_proc_recog.run()
                    print("----Verification procedure recognition results stored at:", config.SIM_RESULTS)
                    logger.info("Verification procedure recognition completed successfully")
                except Exception as e:
                    logger.error(f"Verification procedure recognition failed: {str(e)}")
                    print(f"Error in verification procedure recognition: {str(e)}")
                    continue

                # Vulnerability discovery
                print("--------------------------------------------------------------------")
                print("Start vulnerability discovery...")
                try:
                    vuln_discov = VulnDiscov()
                    vuln_discov.run()
                    print("----Vulnerability discovery results stored at:", config.VULN_RESULTS)
                    print("\n")
                    logger.info("Vulnerability discovery completed successfully")
                    success_count += 1
                except Exception as e:
                    logger.error(f"Vulnerability discovery failed: {str(e)}")
                    print(f"Error in vulnerability discovery: {str(e)}")
                    continue

                count += 1

            except Exception as e:
                logger.error(f"Error processing {root_path}: {str(e)}")
                print(f"Error processing {root_path}: {str(e)}")
                continue

        logger.info(f"Analysis completed. Processed {success_count}/{len(root_paths)} firmware images successfully.")
        return success_count > 0

    except Exception as e:
        logger.error(f"Fatal error in main: {str(e)}")
        print(f"Fatal error: {str(e)}")
        return False  


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description="Script for analyzing firmware images using ChkUp.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --firmware_path /path/to/firmware --results_path /path/to/results
  %(prog)s --firmware_path ./Firmware-Dataset/fws/ --results_path ./results
        """
    )

    # Add arguments
    parser.add_argument(
        "--firmware_path",
        type=str,
        required=True,
        help="Path to the unpacked firmware image directory",
        dest="input_path"
    )
    parser.add_argument(
        "--results_path",
        type=str,
        default="./results",
        help="Path to the results folder (default: ./results)",
        dest="results_path"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose logging"
    )

    # Parse the arguments
    args = parser.parse_args()

    # Configure logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.setLevel(logging.DEBUG)

    try:
        # Call the main function with the parsed arguments
        success = main(args.input_path, args.results_path)

        if success:
            print("\n" + "="*70)
            print("Analysis completed successfully!")
            print(f"Results available in: {os.path.abspath(args.results_path)}")
            sys.exit(0)
        else:
            print("\n" + "="*70)
            print("Analysis failed or completed with errors.")
            print("Check the logs above for detailed error information.")
            sys.exit(1)

    except KeyboardInterrupt:
        print("\nAnalysis interrupted by user.")
        sys.exit(130)
    except Exception as e:
        logger.error(f"Unexpected error: {str(e)}")
        print(f"Unexpected error: {str(e)}")
        sys.exit(1)
