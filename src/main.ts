import './styles.css';
import './ui/acts';
import './ui/strip';
import {mountAkeLadderChallenge} from './student-challenge';

mountAkeLadderChallenge(document.querySelector<HTMLElement>('#challenge')!);
